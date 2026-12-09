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

/// Whether a credential's authenticator data says it is synced: backup
/// eligible (BE) or backed up (BS), as a passkey in a phone's password
/// manager is. A security key sets neither. Pure.
pub(crate) fn is_synced(auth_data: &[u8]) -> bool {
    auth_data.get(32).is_some_and(|flags| flags & 0x18 != 0)
}

/// Whether the authenticator verified the person (UV: a PIN, a fingerprint,
/// the phone's own lock). Every roaming key is asked for it. Pure.
pub(crate) fn user_verified(auth_data: &[u8]) -> bool {
    auth_data.get(32).is_some_and(|flags| flags & 0x04 != 0)
}

/// A new key's default label and the word sentences use for it, from how
/// it was reached and what its own data says: a synced credential is a
/// "synced passkey" (the phone's word when it came by phone), anything else
/// a security key. Pure.
pub(crate) fn kind_words(transport: Transport, synced: bool) -> (&'static str, &'static str) {
    match (transport, synced) {
        (Transport::Phone, true) => ("Phone", "synced passkey"),
        (Transport::Phone, false) => ("Phone", "passkey"),
        (Transport::SecurityKey, true) => ("Synced passkey", "synced passkey"),
        (Transport::SecurityKey, false) => (Transport::SecurityKey.label(), "security key"),
    }
}

/// Said when a synced passkey is added, before the phrase approves it (owner
/// decision: synced passkeys are allowed, with this warning).
pub(crate) const SYNCED_WARNING: &str = "This passkey syncs through your Apple or Google account. Anyone who can use that account's \
     passkeys can approve owner actions, so don't add it to a shared group.";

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
pub(crate) fn new_label(base: &str, creds: &[CredentialSummary]) -> String {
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

/// The wait for a security key to be plugged in or a phone to connect, when
/// both are offered: a phone needs time to scan the code and find this
/// computer over Bluetooth. A key that is plugged in keeps its own window.
const WAIT_TIMEOUT: Duration = Duration::from_secs(120);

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

/// What the live block shows while a ceremony waits. Pure data, so the
/// screen is tested without a terminal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LiveState {
    /// The security key's last state: waiting for one, or for its touch.
    pub(crate) key: Option<Event>,
    /// The phone's code (a FIDO:/ URL) while it is offered.
    pub(crate) qr: Option<String>,
    /// The phone was offered at some point (the code was shown).
    pub(crate) phone_offered: bool,
    pub(crate) phone_connected: bool,
    /// Why the phone is not offered, when the person can change that.
    pub(crate) note: Option<&'static str>,
    /// The helper said it is checking Bluetooth and has not said the result.
    pub(crate) probing: bool,
    /// The security key failed before it was chosen: only the phone is left.
    pub(crate) key_failed: bool,
}

impl LiveState {
    /// Take one event in. Pure.
    pub(crate) fn apply(&mut self, e: &Event) {
        if matches!(
            e,
            Event::Qr(_) | Event::NoBluetooth | Event::BluetoothOff | Event::BluetoothDenied | Event::PhoneError
        ) {
            self.probing = false;
        }
        match e {
            Event::BluetoothProbe => self.probing = true,
            Event::WaitingForKey | Event::Touch => self.key = Some(e.clone()),
            Event::Qr(url) => {
                self.qr = Some(url.clone());
                self.phone_offered = true;
            }
            Event::PhoneConnected => {
                self.qr = None;
                self.phone_connected = true;
            }
            // The person touched the security key: the phone is no longer
            // offered, and what follows is the key's.
            Event::KeySelected => {
                self.qr = None;
                self.phone_offered = false;
                self.note = None;
            }
            Event::KeyError if self.qr.is_some() => self.key_failed = true,
            // The scan or the tunnel failed before the phone connected: the
            // code is useless now; the security key is still offered.
            Event::PhoneError if !self.phone_connected && self.qr.is_some() => {
                self.qr = None;
                self.note = Some("Your phone could not be reached. A security key can still be used.");
            }
            Event::BluetoothOff => {
                self.note = Some("Bluetooth is off on this computer, so only a security key can be used. Turn it on to use your phone.")
            }
            Event::BluetoothDenied => {
                self.note = Some(
                    "This terminal app may not use Bluetooth, so only a security key can be used. To use your phone, allow it in \
                     System Settings, Privacy & Security, Bluetooth.",
                )
            }
            _ => {}
        }
    }
}

/// The one live line while both a security key and a phone are offered, or
/// the phone is connected. Pure.
pub(crate) fn phone_line(purpose: Purpose, connected: bool) -> &'static str {
    phone_line_for(purpose, connected, false)
}

/// The live line for the phone, and for the phone alone once the security
/// key has failed. Pure.
pub(crate) fn phone_line_for(purpose: Purpose, connected: bool, key_failed: bool) -> &'static str {
    match (purpose, connected) {
        (Purpose::Add, false) if key_failed => "Scan this code with your phone. Esc to go back.",
        (Purpose::Approve, false) if key_failed => "Scan this code with your phone to approve. Esc to use another way.",
        (Purpose::Add, false) => "Touch your security key, or scan this code with your phone. Esc to go back.",
        (Purpose::Approve, false) => "Touch your security key, or scan this code with your phone to approve. Esc to use another way.",
        (Purpose::Add, true) => "Your phone is connected. Follow the steps on your phone. Esc to go back.",
        (Purpose::Approve, true) => "Your phone is connected. Approve on your phone. Esc to use another way.",
    }
}

/// The rows of the live block: the code (drawn by the caller, `qr_rows`,
/// or nothing when it does not fit), then the one live line, then a note.
/// Pure.
pub(crate) fn live_rows(purpose: Purpose, st: &LiveState, qr_rows: Option<Vec<String>>) -> Vec<String> {
    let mut rows = Vec::new();
    if st.phone_connected {
        rows.push(format!("  {}", phone_line(purpose, true)));
    } else if st.qr.is_some() {
        match qr_rows {
            Some(code) => {
                rows.extend(code);
                rows.push(format!("  {}", phone_line_for(purpose, false, st.key_failed)));
                rows.push("  Keep the phone near this computer: they check over Bluetooth that they are close.".to_string());
            }
            // The code would be cut off: the security key alone, and how
            // to get the code.
            None => {
                if let Some(line) = st.key.as_ref().and_then(|k| live_line(purpose, k)) {
                    rows.push(format!("  {line}"));
                }
                rows.push("  Make this window taller to show the code for your phone.".to_string());
            }
        }
    } else if let Some(line) = st.key.as_ref().and_then(|k| live_line(purpose, k)) {
        rows.push(format!("  {line}"));
    }
    if let Some(note) = st.note {
        rows.push(format!("  {note}"));
    }
    rows
}

/// Said when the helper ended while checking Bluetooth: macOS ends a
/// process that asks for Bluetooth from a terminal app that may not use it.
pub(crate) const NO_BLUETOOTH_HERE: &str =
    "This terminal app cannot use Bluetooth, so only a security key can be used. To use your phone, run this in Terminal or iTerm2.";

/// Whether a ceremony that offered both must run again with the security key
/// alone: the helper ended, with no result, while it was checking Bluetooth.
/// Pure.
pub(crate) fn retry_key_alone(outcome: &Outcome, st: &LiveState) -> bool {
    matches!(outcome, Outcome::Refused(r) if r == "failed") && st.probing
}

/// Run one ceremony offering a security key and a phone at once; when the
/// phone side cannot even be probed here, the security key alone, once.
/// The live state says whether the phone was offered.
fn run_both(req: &fido::Request, purpose: Purpose) -> Result<(Outcome, LiveState)> {
    let mut screen = Terminal::new(purpose);
    let outcome = fido::run(req, &mut screen)?;
    if !retry_key_alone(&outcome, &screen.live) {
        return Ok((outcome, screen.live.clone()));
    }
    let mut alone = req.clone();
    alone.transport = "usb";
    let mut screen = Terminal::new(purpose);
    screen.live.note = Some(NO_BLUETOOTH_HERE);
    let outcome = fido::run(&alone, &mut screen)?;
    Ok((outcome, screen.live.clone()))
}

/// The sentence for a refusal when a phone may have been offered: the
/// phone's own reasons, and a timeout that names both. Otherwise the
/// security key's sentence. Pure.
pub(crate) fn refusal_text_offered(purpose: Purpose, reason: &str, phone_offered: bool) -> String {
    let nothing = match purpose {
        Purpose::Add => "Nothing was added.",
        Purpose::Approve => "Nothing was signed.",
    };
    let what = match reason {
        "timeout" if phone_offered => "Neither a security key nor your phone answered in time.",
        "phone_declined" => "Cancelled on your phone.",
        "phone_timeout" => "Your phone did not answer in time.",
        "phone_no_credentials" => "Your phone holds none of your owner keys.",
        "phone_unsupported" => "Your phone cannot hold this kind of key.",
        "phone_failed" => "Your phone could not be reached. Keep it near this computer with Bluetooth on, and try again.",
        _ => return refusal_text(purpose, reason),
    };
    format!("{what} {nothing}")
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
    live: LiveState,
}

impl Terminal {
    fn new(purpose: Purpose) -> Terminal {
        Terminal { purpose, raw: crate::codeentry::RawGuard::enable_inline().ok(), pins_asked: 0, live: LiveState::default() }
    }

    /// Redraw the live block from the state.
    fn draw(&self) {
        let code = self.live.qr.as_deref().filter(|url| ui::qr_fits(url, 4)).map(|url| {
            ui::qr(url).lines().map(str::to_string).collect::<Vec<_>>()
        });
        let rows = live_rows(self.purpose, &self.live, code.filter(|c| !c.is_empty()));
        if !rows.is_empty() {
            ui::block_show(&rows);
        }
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
        if matches!(e, Event::SystemPrompt) {
            if let Some(line) = live_line(self.purpose, e) {
                ui::block_show(&[format!("  {line}")]);
            }
            return None;
        }
        self.live.apply(e);
        self.draw();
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

/// `owner add-passkey`, a security key or a phone, offered at once: create a
/// discoverable credential (a security key's PIN required, credProtect 3 so
/// the key refuses to sign without it; a phone verifies the person itself),
/// then the recovery phrase approves `CredAdd { held_on: None }`. The phone
/// is offered only where Bluetooth is usable; elsewhere this is the security
/// key alone, worded as before.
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
        transport: "any",
        uv: "required",
        timeout_ms: WAIT_TIMEOUT.as_millis() as u64,
        user_id: URL_SAFE_NO_PAD.encode(random::<16>()?),
    };
    let (ran, live) = run_both(&req, Purpose::Add)?;
    let phone_offered = live.phone_offered;
    let created = match ran {
        Outcome::Done(v) => v,
        Outcome::Refused(reason) => {
            return Err(err(ExitKind::Denied, refusal_text_offered(Purpose::Add, &reason, phone_offered)));
        }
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
    // Named from the authenticator's own data: synced (BE or BS) or not.
    let (base, kind_word) = kind_words(transport, is_synced(&auth_data));
    let label = label.map(str::to_string).unwrap_or_else(|| new_label(base, &creds));
    let obj = Object::CredAdd {
        cred: Credential { kind: CredKind::Passkey, key: signer(&public), label: label.clone(), held_on: None },
    };
    if !json_output {
        // A synced passkey: said before the phrase is asked for, so the
        // owner can still back out (Esc at the phrase prompt).
        if is_synced(&auth_data) {
            ui::say(&format!("  {SYNCED_WARNING}"));
        }
        ui::say(&format!("  Your {kind_word} is ready. The recovery phrase approves adding it."));
    }
    let signed = crate::owner_proof::sign_with_owner_auth(config_dir, ps, obj, auth, false, false, verifier)
        .and_then(|(signed, _)| crate::owner_proof::require_phrase_signed(ps.store(), &signed).map(|()| signed))
        .map_err(|e| {
            err(
                ExitKind::Denied,
                format!("Not added: the recovery phrase did not approve it ({e:#}). The key made on your {kind_word} stays unused."),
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
            transport: "any",
            uv: "required",
            timeout_ms: WAIT_TIMEOUT.as_millis() as u64,
            user_id: String::new(),
        };
        let ran = run_both(&req, Purpose::Approve);
        let phone_offered = ran.as_ref().is_ok_and(|(_, live)| live.phone_offered);
        let ran = ran.map(|(outcome, _)| outcome);
        let got = match ran {
            // A helper that is not the pinned one, or that cannot start, fails
            // closed to the next way, in prose.
            Err(e) => {
                ui::say(&format!("  The security key did not sign: {e:#}. Use another owner credential."));
                return Ok(None);
            }
            Ok(Outcome::Done(v)) => v,
            Ok(Outcome::Refused(reason)) => {
                ui::say(&format!("  {}", refusal_text_offered(Purpose::Approve, &reason, phone_offered)));
                return Ok(None);
            }
            Ok(Outcome::Cancelled { interrupted: true }) => {
                ui::say("  Cancelled. Nothing was signed.");
                std::process::exit(130);
            }
            Ok(Outcome::Cancelled { interrupted: false }) => {
                ui::say(if phone_offered {
                    "  Skipped the security key and the phone. Nothing was signed."
                } else {
                    "  Skipped the security key. Nothing was signed."
                });
                return Ok(None);
            }
        };
        let by_phone = got.get("transport").and_then(Value::as_str) == Some("phone");
        let cdj = b64d(&got, "client_data_json")?;
        let answers = got.get("assertions").and_then(Value::as_array).cloned().unwrap_or_default();
        let mut other = None;
        for a in &answers {
            let (ad, sig) = (b64d(a, "auth_data")?, b64d(a, "signature")?);
            // Every roaming key is asked to verify the person; an answer
            // without it signs nothing, whatever key made it.
            if !user_verified(&ad) {
                continue;
            }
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
            Some(o) if attempt == 0 && by_phone => {
                ui::say(&format!("  That was your passkey '{}'. Scan the new code once more to approve with it.", o.label));
                target = o;
            }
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
        assert_eq!(new_label("Security key", &[]), "Security key");
        let creds = [summary("Security key", &a, None, true), summary("Security key 2", &b, None, false)];
        assert_eq!(new_label("Security key", &creds), "Security key 3");
        assert_eq!(new_label("Phone", &creds), "Phone");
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

    /// The kind and the default name come from the authenticator's own
    /// data: BE or BS means synced; a phone is named for the phone.
    #[test]
    fn a_new_key_is_named_from_its_own_data() {
        let flags = |f: u8| ctap_auth_data(TUNLION_RP_ID, f, 0);
        assert!(!is_synced(&flags(0x45)), "a security key: neither BE nor BS");
        assert!(is_synced(&flags(0x5D)), "a phone passkey: BE and BS");
        assert!(is_synced(&flags(0x4D)), "backup eligible alone");
        assert!(!is_synced(&[0; 10]));
        assert_eq!(kind_words(Transport::Phone, true), ("Phone", "synced passkey"));
        assert_eq!(kind_words(Transport::Phone, false), ("Phone", "passkey"));
        assert_eq!(kind_words(Transport::SecurityKey, true), ("Synced passkey", "synced passkey"));
        assert_eq!(kind_words(Transport::SecurityKey, false), ("Security key", "security key"));
        assert!(user_verified(&flags(0x05)));
        assert!(!user_verified(&flags(0x01)), "presence alone is not verification");
    }

    /// A synced phone passkey is created without credProtect (the phone
    /// verifies the person itself) but never without UV.
    #[test]
    fn a_phone_passkey_is_accepted_with_verification_only() {
        let (sk, _) = key(11);
        let point = sk.verifying_key().to_encoded_point(false);
        let mut a = ctap_auth_data(TUNLION_RP_ID, 0x5D, 0);
        a.extend_from_slice(&[0; 16]);
        a.extend_from_slice(&2u16.to_be_bytes());
        a.extend_from_slice(&[4, 5]);
        a.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        a.extend_from_slice(point.x().unwrap());
        a.extend_from_slice(&[0x22, 0x58, 0x20]);
        a.extend_from_slice(point.y().unwrap());
        let c = check_created(TUNLION_RP_ID, &a, Transport::Phone).unwrap();
        assert_eq!(c.cred_protect, None);
        assert!(is_synced(&a));
        // The same over USB must report credProtect 3.
        assert!(check_created(TUNLION_RP_ID, &a, Transport::SecurityKey).is_err());
        let mut no_uv = a.clone();
        no_uv[32] &= !0x04;
        assert!(check_created(TUNLION_RP_ID, &no_uv, Transport::Phone).is_err());
    }

    fn rows(purpose: Purpose, events: &[Event], qr: Option<Vec<String>>) -> (LiveState, Vec<String>) {
        let mut st = LiveState::default();
        for e in events {
            st.apply(e);
        }
        let r = live_rows(purpose, &st, qr);
        (st, r)
    }

    /// With no Bluetooth the screen is the security key's, word for word as
    /// before; nothing mentions a phone.
    #[test]
    fn without_bluetooth_only_the_security_key_is_shown() {
        let (st, r) = rows(Purpose::Add, &[Event::WaitingForKey], None);
        assert_eq!(r, ["  Insert your security key. Esc to go back."]);
        assert!(!st.phone_offered);
        let (_, r) = rows(Purpose::Approve, &[Event::WaitingForKey, Event::Touch], None);
        assert_eq!(r, ["  Touch your security key to approve. Esc to use another way."]);
        assert_eq!(refusal_text_offered(Purpose::Add, "timeout", false), refusal_text(Purpose::Add, "timeout"));
    }

    /// Both offered at once: the code, one line naming both, the proximity
    /// note; the phone connecting replaces the code; a key's touch state
    /// does not hide the code.
    #[test]
    fn a_security_key_and_a_phone_are_offered_at_once() {
        let code = Some(vec!["  ##".to_string(), "  ##".to_string()]);
        let qr = Event::Qr("FIDO:/1234".into());
        let (st, r) = rows(Purpose::Add, &[Event::WaitingForKey, qr.clone()], code.clone());
        assert!(st.phone_offered);
        assert_eq!(&r[..2], ["  ##", "  ##"]);
        assert_eq!(r[2], "  Touch your security key, or scan this code with your phone. Esc to go back.");
        assert!(r[3].contains("over Bluetooth"));
        let (_, r) = rows(Purpose::Approve, &[qr.clone(), Event::Touch], code.clone());
        assert_eq!(r[2], "  Touch your security key, or scan this code with your phone to approve. Esc to use another way.");
        let (st, r) = rows(Purpose::Add, &[qr.clone(), Event::PhoneConnected], code.clone());
        assert_eq!(r, ["  Your phone is connected. Follow the steps on your phone. Esc to go back."]);
        assert!(st.qr.is_none() && st.phone_offered);
        // The code does not fit: the key alone, and how to see the code.
        let (_, r) = rows(Purpose::Add, &[Event::WaitingForKey, qr.clone()], None);
        assert_eq!(r, ["  Insert your security key. Esc to go back.", "  Make this window taller to show the code for your phone."]);
        // The phone side failed before connecting: the code goes, the key stays.
        let (st, r) = rows(Purpose::Add, &[Event::WaitingForKey, qr, Event::PhoneError], code);
        assert!(st.qr.is_none());
        assert_eq!(r[0], "  Insert your security key. Esc to go back.");
        assert!(r[1].contains("could not be reached"), "{r:?}");
    }

    /// Bluetooth off or not allowed: the key alone, and prose saying how to
    /// get the phone (C4: no command to run, the setting named).
    #[test]
    fn bluetooth_off_or_denied_says_how_to_get_the_phone() {
        let (_, r) = rows(Purpose::Add, &[Event::BluetoothOff, Event::WaitingForKey], None);
        assert_eq!(r[0], "  Insert your security key. Esc to go back.");
        assert!(r[1].contains("Bluetooth is off") && r[1].contains("Turn it on"), "{r:?}");
        let (_, r) = rows(Purpose::Approve, &[Event::BluetoothDenied, Event::Touch], None);
        assert!(r[1].contains("Privacy & Security, Bluetooth"), "{r:?}");
    }

    /// A helper that ended while checking Bluetooth (macOS ends a process
    /// whose terminal app may not use it) is run again with the key alone;
    /// any other failure is not.
    #[test]
    fn a_helper_ended_by_the_bluetooth_check_runs_the_key_alone() {
        let failed = Outcome::Refused("failed".into());
        let (st, _) = rows(Purpose::Add, &[Event::BluetoothProbe, Event::WaitingForKey], None);
        assert!(retry_key_alone(&failed, &st));
        assert!(!retry_key_alone(&Outcome::Refused("timeout".into()), &st));
        for done in [Event::NoBluetooth, Event::BluetoothOff, Event::Qr("FIDO:/1".into())] {
            let (st, _) = rows(Purpose::Add, &[Event::BluetoothProbe, done.clone()], None);
            assert!(!retry_key_alone(&failed, &st), "{done:?}");
        }
        let (st, r) = rows(Purpose::Add, &[Event::BluetoothProbe, Event::NoBluetooth, Event::WaitingForKey], None);
        assert!(!st.phone_offered && st.note.is_none());
        assert_eq!(r, ["  Insert your security key. Esc to go back."], "no Bluetooth: no word about it");
    }

    /// A touch on the security key while the code shows takes the phone
    /// away; a key that fails before it is chosen leaves the phone alone.
    #[test]
    fn choosing_the_key_or_losing_it_changes_what_is_offered() {
        let code = Some(vec!["  ##".to_string()]);
        let qr = Event::Qr("FIDO:/1".into());
        let (st, r) = rows(Purpose::Add, &[qr.clone(), Event::Touch, Event::KeySelected, Event::Touch], code.clone());
        assert!(st.qr.is_none() && !st.phone_offered);
        assert_eq!(r, ["  Touch your security key. Esc to go back."]);
        let (st, r) = rows(Purpose::Approve, &[qr, Event::Touch, Event::KeyError], code);
        assert!(st.key_failed);
        assert_eq!(r[1], "  Scan this code with your phone to approve. Esc to use another way.");
    }

    #[test]
    fn the_synced_warning_names_the_account_and_the_risk() {
        assert!(SYNCED_WARNING.contains("Apple or Google account"));
        assert!(SYNCED_WARNING.contains("don't add it to a shared group"));
        assert!(!SYNCED_WARNING.contains("tunlion "), "prose only, no command");
    }

    #[test]
    fn the_phone_reasons_are_said_as_the_phone() {
        assert_eq!(refusal_text_offered(Purpose::Add, "phone_declined", true), "Cancelled on your phone. Nothing was added.");
        assert_eq!(
            refusal_text_offered(Purpose::Approve, "timeout", true),
            "Neither a security key nor your phone answered in time. Nothing was signed."
        );
        assert!(refusal_text_offered(Purpose::Approve, "phone_failed", true).contains("Bluetooth on"));
        assert_eq!(refusal_text_offered(Purpose::Add, "pin_wrong", true), refusal_text(Purpose::Add, "pin_wrong"));
        for r in ["phone_declined", "phone_timeout", "phone_no_credentials", "phone_unsupported", "phone_failed"] {
            assert!(!refusal_text_offered(Purpose::Add, r, true).contains("security key did not answer"), "{r}");
        }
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
