//! Turning lockdown off: it takes the owner's approval, from a person at this
//! device (owner decision). Turning it on takes nothing.
//!
//! `tunlion set lockdown off` asks the daemon for a fresh, single-use
//! challenge, signs [`lockdown_off_message`] (the purpose, the challenge and
//! this device's key) with a credential that needs a person, and sends it
//! back; the daemon verifies it before it clears lockdown and writes "off".
//! A settings-file edit to "off" without that is ignored (access_gate).
//!
//! Which credentials count: a live owner credential of rank 2 or more, that
//! is a passkey (Touch ID or Windows Hello key, a security key, a phone) or
//! the recovery phrase. The owner key held in a file (rank 1) does not: any
//! process running as the user, including one a served shell left behind,
//! can read that file. A passkey signs only after a touch or biometric on
//! this device (its hardware enforces it), and the phrase is typed by a
//! person; a served session reaches neither prompt by itself: the Touch ID
//! dialog shows on this device's screen and needs a finger here, and the
//! phrase is never stored.
//!
//! Without a terminal (`--json`, the desktop app) only the Secure Enclave key approves (Touch ID or the Mac password):
//! the phrase needs typing, so it is never asked for there, and a served
//! session is refused before any prompt.
//!
//! [`lockdown_off_message`]: filament_peerloop::access_gate::lockdown_off_message

use anyhow::Result;
use serde_json::{json, Value};
use tunlion_objects::{Alg, PublicKey, Verifier};

use crate::exit_codes::{err, ExitKind};
use crate::ctl::DaemonReply;
use crate::owner_proof::CredentialSummary;

/// What `set lockdown off` says without a terminal (C4: prose; no command
/// carries a secret).
pub(crate) const NEEDS_A_PERSON: &str = "refused: turning lockdown off needs your approval from a person at this device (Touch ID, Windows Hello, a security key or your recovery phrase); run `tunlion set lockdown off` at its terminal";

/// Without a terminal (`--json`, the desktop app) only the Secure Enclave key approves (Touch ID or the Mac password):
/// the Secure Enclave key asks a person at every signature. The recovery
/// phrase needs typing, so it is never asked for here.
pub(crate) const NEEDS_TOUCH_ID: &str = "refused: without a terminal, turning lockdown off is approved only with Touch ID or your Mac password, through a key this device does not hold; run `tunlion set lockdown off` at its terminal";

/// After an approved off: a `pair` already serving in the foreground keeps
/// its own lockdown until it restarts.
pub(crate) const STILL_LOCKED_NOTE: &str =
    "A pairing already serving in another terminal stays locked until it restarts.";

/// The prompt, by the credential that will be asked.
pub(crate) fn prompt_line(touch_id: bool) -> &'static str {
    if touch_id {
        "Turning lockdown off needs your approval. Touch ID to continue, Esc to cancel."
    } else {
        "Turning lockdown off needs your approval. Enter your recovery phrase to continue, Esc to cancel."
    }
}

/// What the approval approves, as the Touch ID prompt and the phrase prompt
/// name it. Pure.
pub(crate) fn approves(device: &crate::device_names::DeviceAddr) -> String {
    format!("turn lockdown off on {device}", device = device.shown())
}

/// An approval as sent to the daemon: the signer's key, its signature over
/// the message, and the challenge it signed.
pub(crate) fn approval_json(signer: &PublicKey, sig: &[u8], nonce: &[u8; 32]) -> Value {
    json!({
        "alg": match signer.alg { Alg::Ed25519 => "ed25519", Alg::P256 => "p256" },
        "key": hex::encode(&signer.key),
        "sig": hex::encode(sig),
        "nonce": hex::encode(nonce),
    })
}

/// The challenge an approval names. Pure.
pub(crate) fn approval_nonce(approval: &Value) -> Option<[u8; 32]> {
    let raw = hex::decode(approval["nonce"].as_str()?).ok()?;
    raw.try_into().ok()
}

/// Whether `approval` is a person's signature over `message`: a live owner
/// credential of rank 2 or more among `creds`, whose signature verifies.
/// Pure but for the verifier.
pub(crate) fn check_approval(
    creds: &[CredentialSummary],
    verifier: &dyn Verifier,
    message: &[u8],
    approval: &Value,
) -> Result<(), String> {
    let alg = match approval["alg"].as_str() {
        Some("ed25519") => Alg::Ed25519,
        Some("p256") => Alg::P256,
        _ => return Err("the approval names no key".into()),
    };
    let key = hex::decode(approval["key"].as_str().unwrap_or_default()).map_err(|_| "the approval's key is not hex")?;
    let sig = hex::decode(approval["sig"].as_str().unwrap_or_default()).map_err(|_| "the approval's signature is not hex")?;
    let signer = PublicKey { alg, key };
    let Some(cred) = creds.iter().find(|c| c.key == signer && c.live) else {
        return Err("the approval is not signed by a live owner credential of this mesh".into());
    };
    if cred.rank < 2 {
        return Err("the owner key held in a file does not count: turning lockdown off needs a person (Touch ID, Windows Hello, a security key or the recovery phrase)".into());
    }
    if !verifier.verify(&signer, message, &sig) {
        return Err("the approval's signature does not verify".into());
    }
    Ok(())
}

/// What an approval whose challenge is not pending for its requester is told.
const STALE_CHALLENGE: &str = "the approval's challenge is unknown, already used or expired";

/// The verifier a lockdown-off approval must pass: user verification
/// required for a passkey (a touch alone, or a passkey that signs with no
/// biometric or PIN, is no person at this device), as for an ask to the
/// phone.
pub(crate) fn approval_verifier() -> tunlion_owner_proof::OwnerVerifier {
    tunlion_owner_proof::OwnerVerifier { rp: tunlion_owner_proof::webauthn::RelyingParty::tunlion(), check: tunlion_owner_proof::webauthn::UserCheck::Verification }
}

/// Check `approval` for this device `me`, in [`take_after_check`]'s order:
/// the challenge must be pending for `requester`, then the approval must
/// verify with `verifier`, and only then is the challenge used up. An
/// approval that does not verify leaves the challenge as it was. Pure but
/// for the challenge table and the verifier.
pub(crate) fn approve_with(
    approval: &Value,
    creds: &[CredentialSummary],
    me: &tunlion_objects::DeviceKey,
    verifier: &dyn Verifier,
    requester: Option<&str>,
) -> Result<(), String> {
    take_after_check(approval, requester, |nonce| {
        let message = filament_peerloop::access_gate::lockdown_off_message(nonce, me);
        check_approval(creds, verifier, &message, approval)
    })
}

/// Verify `approval` in this process and, when it holds, turn lockdown off:
/// the challenge is used up, the settings file says off, the latch goes. The
/// challenge must be one issued to `requester` (`None`: a process on this
/// device; `Some(pid)`: the sibling on that link), and it is used up only
/// once the signature verified, so a bad approval sent first does not spend
/// the owner's. The daemon runs this for `set`; `set` runs it itself when no
/// daemon runs.
pub(crate) fn approve_here(approval: Option<&Value>, requester: Option<&str>) -> Result<(), String> {
    let approval = approval.ok_or("no approval was sent")?;
    let me = crate::overlay::overlay_pubkey_bytes().map_err(|_| "this device's key could not be read")?;
    let dir = crate::settings::config_dir();
    let ps = filament_peerloop::access_store::PersistentAccessStore::open_with_verifier(
        &dir,
        std::sync::Arc::new(tunlion_owner_proof::OwnerVerifier::tunlion()),
    )
    .map_err(|e| format!("the access store could not be read: {e}"))?;
    let creds = crate::owner_proof::collect_credentials(
        ps.store(),
        Some(&me),
        ps.local_state(),
        filament_peerloop::access_store::now_utc_secs(),
    );
    approve_with(approval, &creds, &me, &approval_verifier(), requester)?;
    crate::settings::write_lockdown_off().map_err(|e| format!("the settings file could not be written: {e}"))?;
    filament_peerloop::access_gate::approve_lockdown_off();
    Ok(())
}

/// The order [`approve_here`] keeps: the challenge must be pending for
/// `requester`, then `check` must pass, and only then is the challenge used
/// up. Two copies of one good approval race at the take; only one finds it.
/// Pure but for the challenge table.
pub(crate) fn take_after_check(
    approval: &Value,
    requester: Option<&str>,
    check: impl FnOnce(&[u8; 32]) -> Result<(), String>,
) -> Result<(), String> {
    let nonce = approval_nonce(approval).ok_or("the approval names no challenge")?;
    if !filament_peerloop::access_gate::lockdown_challenge_pending(&nonce, requester) {
        return Err(STALE_CHALLENGE.into());
    }
    check(&nonce)?;
    if !filament_peerloop::access_gate::take_lockdown_challenge(&nonce, requester) {
        return Err(STALE_CHALLENGE.into());
    }
    Ok(())
}

/// Sign `message` with a credential that needs a person, here: Touch ID when
/// this Mac holds the key, else the recovery phrase. The prompts name what is
/// approved ("turn lockdown off on <target>"), so a prompt another process
/// started cannot pass for something else.
fn sign_approval(dir: &std::path::Path, message: &[u8], target: &str, at_terminal: bool) -> Result<(PublicKey, Vec<u8>)> {
    let verifier = tunlion_owner_proof::OwnerVerifier::tunlion();
    let what = approves(&crate::device_names::DeviceAddr::new(target));
    dispatch_approval(
        at_terminal,
        touch_id_here(dir),
        || crate::touchid::sign_bytes(dir, message, &what, &verifier),
        || {
            let words = zeroize::Zeroizing::new(crate::prompt_secret(&format!("  Recovery phrase to {what}: "))?);
            let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::parse(&words)
                .map_err(|e| err(ExitKind::Usage, format!("{e}")))?;
            let sk = phrase.signing_key();
            Ok((sk.public_key(), sk.sign(message).to_vec()))
        },
    )
}

/// Run the one signer `approver` picks: without a terminal the phrase
/// signer is never called, whatever else holds. Pure but for the signers.
pub(crate) fn dispatch_approval<T>(
    at_terminal: bool,
    touch_id: bool,
    touch: impl FnOnce() -> Result<T>,
    phrase: impl FnOnce() -> Result<T>,
) -> Result<T> {
    match approver(at_terminal, touch_id) {
        Approver::None => Err(err(ExitKind::Denied, NEEDS_TOUCH_ID)),
        Approver::TouchId => {
            if at_terminal {
                crate::render::indented_line(&prompt_line(true));
            }
            touch()
        }
        Approver::Phrase => {
            crate::render::indented_line(&prompt_line(false));
            phrase()
        }
    }
}

fn phrase_approval(message: &[u8], what: &str) -> Result<(PublicKey, Vec<u8>)> {
    let words = zeroize::Zeroizing::new(crate::prompt_secret(&format!("  Recovery phrase to {what}: "))?);
    let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::parse(&words)
        .map_err(|e| err(ExitKind::Usage, format!("{e}")))?;
    let sk = phrase.signing_key();
    Ok((sk.public_key(), sk.sign(message).to_vec()))
}

/// Whether this Mac's Touch ID owner key signs here (the owner's one
/// answer, `owner_authority::owner_key_here`: held here, with the helper
/// this build pins).
fn touch_id_here(dir: &std::path::Path) -> bool {
    filament_peerloop::owner_authority::owner_key_here(dir).passkey.is_some()
}

/// Who approves, by where the command runs. Pure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Approver {
    TouchId,
    Phrase,
    None,
}

/// At a terminal: Touch ID when this device holds it, else the phrase.
/// Without one: Touch ID only, never the phrase and never a key held in a
/// file (`check_approval` refuses that key anyway). Pure.
pub(crate) fn approver(at_terminal: bool, touch_id: bool) -> Approver {
    match (at_terminal, touch_id) {
        (_, true) => Approver::TouchId,
        (true, false) => Approver::Phrase,
        (false, false) => Approver::None,
    }
}

/// Whether a person can answer at this process's terminal: interactive, a
/// terminal on stderr, no `--json`.
fn at_terminal(json_out: bool) -> bool {
    !json_out && crate::interactive_allowed() && std::io::IsTerminal::is_terminal(&std::io::stderr())
}

/// The device name as a Touch ID prompt may show it: letters, digits, `.`,
/// `-` and `_`, at most 63 characters, not starting with `-` or `.`. Any
/// other name is not shown in a prompt without a terminal. Pure.
pub(crate) fn prompt_name(device: &str) -> Option<&str> {
    let ok = !device.is_empty()
        && device.len() <= 63
        && !device.starts_with(['-', '.'])
        && device.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    ok.then_some(device)
}

/// A served shell or exec never turns lockdown off, nor raises the prompt
/// that would: refused before anything is asked.
///
/// An accident guard, not a boundary: it reads the served-session marker,
/// which a process can drop (`env -u`, a `setsid` orphan). The boundary is
/// the person's finger at every signature, and the prompt naming the action.
fn refuse_served() -> Result<()> {
    served_refusal(served_marked(), crate::settings::LOCKDOWN_REMOTE_OFF)
}

/// This process carries the served-session marker.
pub(crate) fn served_marked() -> bool {
    std::env::var_os(filament_peerloop::shell::user_env::REMOTE_SESSION_ENV).is_some()
}

/// The refusal `why` for a process a served session started (`marked`).
/// Pure.
pub(crate) fn served_refusal(marked: bool, why: &str) -> Result<()> {
    if marked {
        return Err(err(ExitKind::Denied, why.to_string()));
    }
    Ok(())
}

/// How long the phone may be waited on for another device's challenge: its
/// 2-minute life, less a margin for the round trips around it.
const REMOTE_CHALLENGE_WINDOW: std::time::Duration = std::time::Duration::from_secs(100);

/// The `--json` result of an approved off.
fn done_json(device: Option<&str>) -> Value {
    json!({ "ok": true, "verb": "set", "key": "lockdown", "value": "off", "device": device })
}


/// Whether one of the owner's phones may be asked from here at all (never
/// from a served session), before a challenge is fetched.
fn phone_possible(core: &dyn crate::phone_ask::AskCore) -> bool {
    !crate::phone_ask::served_marked() && !core.receivers(filament_peerloop::access_store::now_utc_secs()).is_empty()
}

/// The approval, asking the owner's phone first when it may be asked for
/// this challenge (design spec section 3): at a terminal the live line, Esc
/// to the picker (Touch ID, the recovery phrase); with `--json` (D9, v1.2)
/// the phone and then Touch ID, never the phrase. With no phone, as before.
fn approve(
    dir: &std::path::Path,
    message: &[u8],
    target: &str,
    terminal: bool,
    core: &dyn crate::phone_ask::AskCore,
    payload: tunlion_objects::AskPayload,
    deadline: Option<std::time::Instant>,
) -> Result<(PublicKey, Vec<u8>)> {
    use crate::phone_ask::{Approval, Chosen, Unattended, Way};
    let now = filament_peerloop::access_store::now_utc_secs();
    let served = crate::phone_ask::served_marked();
    let Some(payload) = crate::phone_ask::offer(core, payload, true, served, now) else {
        // No phone: as before (#1112): Touch ID or the Mac password, or the
        // phrase at a terminal.
        return sign_approval(dir, message, target, terminal);
    };
    let verifier = tunlion_owner_proof::OwnerVerifier::tunlion();
    let touch_id = touch_id_here(dir);
    let what = approves(&crate::device_names::DeviceAddr::new(target));
    let other_answer = || Err(err(ExitKind::Denied, "refused: the phone answered for something else; nothing was signed"));
    // This device's own check of the phone's approval (defence in depth).
    let vet = crate::owner_proof::phone_vet(dir, crate::overlay::overlay_pubkey_bytes().ok(), &verifier, &payload);
    if terminal {
        let mut others = Vec::new();
        if touch_id {
            others.push(Way::Chip);
        }
        others.push(Way::Phrase);
        return match crate::phone_ask::interactive(core, dir, &payload, &others, &mut crate::phone_ask::TermUi, &vet, deadline)
            .map_err(crate::phone_ask::stop_error)?
        {
            Chosen::Phone(Approval::LockdownOff { key, sig }) => Ok((key, sig)),
            Chosen::Phone(Approval::Object(_)) => other_answer(),
            Chosen::Way(Way::Chip) => crate::touchid::sign_bytes(dir, message, &what, &verifier),
            Chosen::Way(_) => phrase_approval(message, &what),
        };
    }
    let watch = crate::phone_ask::ParentWatch::start();
    let mut announce = |s: &crate::owner_ask_api::AskStarted| crate::ui::json_event(&crate::phone_ask::started_event(s));
    let outcome = match crate::phone_ask::unattended(core, dir, &payload, std::thread::sleep, &|| watch.stopped(), &|| watch.chose_other(), &vet, &mut announce, deadline) {
        Ok(o) => o,
        Err(e) => match e.downcast_ref::<crate::phone_ask::Stopped>() {
            Some(crate::phone_ask::Stopped(code)) => crate::exit_codes::interrupted_exit(*code),
            None => return Err(e),
        },
    };
    match outcome {
        Unattended::Approved(Approval::LockdownOff { key, sig }) => Ok((key, sig)),
        Unattended::Approved(Approval::Object(_)) => other_answer(),
        // Never over a dead challenge: past its end, nothing more is asked.
        Unattended::Next(_) if deadline.is_some_and(|d| std::time::Instant::now() >= d) => {
            Err(err(ExitKind::Unreachable, crate::phone_ask::WINDOW_CLOSED_LINE))
        }
        Unattended::Next(_) if touch_id => crate::touchid::sign_bytes(dir, message, &what, &verifier),
        Unattended::Next(failure) => Err(failure),
    }
}


/// `tunlion set lockdown off --device <name>`: turn lockdown off on another
/// of the owner's own devices, approving here. The target verifies the
/// approval against its own owner credentials.
pub(crate) async fn run_remote(device: &crate::device_names::DeviceAddr, json_out: bool) -> Result<()> {
    refuse_served()?;
    let terminal = at_terminal(json_out);
    let dir = crate::settings::config_dir();
    let core = crate::phone_ask::core(&dir);
    let phone = phone_possible(&*core);
    // Without a terminal: Touch ID or the Mac password (#1112), or the
    // owner's phone with --json (D9).
    if !terminal && !touch_id_here(&dir) && !(json_out && phone) {
        return Err(err(ExitKind::Denied, NEEDS_A_PERSON_REMOTE));
    }
    // Without a terminal the prompt is all the person sees: it names a
    // device this one has on record, by a plain name.
    // The key on record for that name: only from a certificate this owner
    // signed, never a self-cert (#1099).
    let owner = crate::identity_role::Role::current().owner_key();
    let recorded = verified_record_key(
        crate::device_names::cert_named(device.address_form()).as_ref(),
        owner.as_ref(),
        crate::identity::now_secs(),
    );
    if !terminal && (prompt_name(device.address_form()).is_none() || recorded.is_none()) {
        return Err(err(ExitKind::Denied, format!("{NEEDS_A_PERSON_REMOTE} (without a terminal, only a device with a plain name on record here)")));
    }
    if !crate::daemon_running() {
        return Err(err(
            ExitKind::Unreachable,
            format!("reaching {device} goes through this device's daemon, which is not running:  tunlion up", device = device.shown()),
        ));
    }
    let asked = match crate::ctl::try_remote_lockdown(device.address_form(), None).await {
        DaemonReply::Answered(v) => v,
        DaemonReply::Refused(why) => {
            return Err(err(ExitKind::Denied, format!("refused: {device} gave no challenge: {why}", device = device.shown())));
        }
        DaemonReply::NoAnswer(why) => return Err(no_daemon_answer(why)),
    };
    let nonce: [u8; 32] = hex::decode(asked["nonce"].as_str().unwrap_or_default())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| err(ExitKind::Denied, format!("{device} gave no challenge to approve", device = device.shown())))?;
    let target: [u8; 32] = hex::decode(asked["device"].as_str().unwrap_or_default())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| err(ExitKind::Denied, format!("{device} did not name its key", device = device.shown())))?;
    // Sign only for the device named: its key must be the one the link to it
    // proved and, where this device has a record of it, that record's key. A
    // sibling relaying another device's challenge is refused here too.
    if let Err(why) = challenge_names(&asked, &target, recorded.as_ref()) {
        return Err(err(ExitKind::Denied, format!("refused: nothing was signed: {why}")));
    }
    let message = filament_peerloop::access_gate::lockdown_off_message(&nonce, &target);
    let payload = tunlion_objects::AskPayload::LockdownOff { challenge: nonce, device: target };
    // The target's challenge lives CHALLENGE_TTL (2 minutes) from when it
    // drew it: the phone is waited on only while it can still be spent.
    let deadline = std::time::Instant::now() + REMOTE_CHALLENGE_WINDOW;
    let (signer, sig) = approve(&dir, &message, device.address_form(), terminal, &*core, payload, Some(deadline))?;
    let approval = approval_json(&signer, &sig, &nonce);
    let stays_on = |why: String| err(ExitKind::Denied, format!("refused: lockdown stays on on {device}: {why}", device = device.shown()));
    let done = match crate::ctl::try_remote_lockdown(device.address_form(), Some(&approval)).await {
        DaemonReply::Answered(v) => v,
        DaemonReply::Refused(why) => return Err(stays_on(why)),
        DaemonReply::NoAnswer(why) => return Err(no_daemon_answer(why)),
    };
    off_confirmed(&done, &target).map_err(stays_on)?;
    if json_out {
        crate::ui::json_out(&done_json(Some(device.address_form())));
        return Ok(());
    }
    crate::render::lockdown_device_off(&device);
    Ok(())
}

/// The key this device's record of a device names, but only from a
/// certificate THIS owner signed (`verify_chain` against `owner`, the owner
/// key here or the one this device's own certificate names) that has not
/// expired, and never a self-certificate: `verify` alone checks a certificate
/// against its own `user_pub`, so any self-signed one would pass. Never an
/// unsigned `devicePub` field either. A consistency check only: the real
/// binding is the key the link to the device proved, which the daemon checks
/// first. Pure.
pub(crate) fn verified_record_key(
    cert: Option<&filament_id::DeviceCert>,
    owner: Option<&[u8; 32]>,
    now: u64,
) -> Option<[u8; 32]> {
    let (cert, owner) = (cert?, owner?);
    if cert.is_self_cert() || cert.verify_chain(owner, now).is_err() {
        return None;
    }
    Some(cert.device_pub)
}

/// Whether a challenge from `device` names it: `target` (the key in the
/// answer) is the key the link to it proved, and the key this device has on
/// record for it, when it has one. Pure.
pub(crate) fn challenge_names(asked: &Value, target: &[u8; 32], recorded: Option<&[u8; 32]>) -> Result<(), String> {
    if asked["link_device"].as_str() != Some(hex::encode(target).as_str()) {
        return Err("the answer names another device than the one the link reached".into());
    }
    if recorded.is_some_and(|r| r != target) {
        return Err("the answer names another device than the one on record for that name".into());
    }
    Ok(())
}

/// Whether the daemon's reply to an approval shows lockdown off on `target`:
/// `ok`, the target's key and its lockdown now, off. Pure.
pub(crate) fn off_confirmed(done: &Value, target: &[u8; 32]) -> Result<(), String> {
    if done["ok"].as_bool() != Some(true) {
        return Err("no answer".into());
    }
    if done["device"].as_str() != Some(hex::encode(target).as_str()) {
        return Err("the answer does not name that device".into());
    }
    if done["lockdown"].as_bool() != Some(false) {
        return Err("the device did not say its lockdown is off".into());
    }
    Ok(())
}

/// The error when this device's daemon gave no answer: why, in the one
/// sentence for it.
fn no_daemon_answer(why: crate::ctl::NoAnswer) -> anyhow::Error {
    err(ExitKind::Unreachable, format!("this device's daemon gave no answer: {}", why.sentence()))
}

/// `tunlion set lockdown off --device` without a terminal.
pub(crate) const NEEDS_A_PERSON_REMOTE: &str = "refused: turning lockdown off on another of your devices needs your approval from a person at this device (Touch ID or your recovery phrase); run the same command at its terminal";

/// `tunlion set lockdown off` while lockdown is on.
pub(crate) async fn run(json_out: bool) -> Result<()> {
    refuse_served()?;
    let terminal = at_terminal(json_out);
    let dir = crate::settings::config_dir();
    let core = crate::phone_ask::core(&dir);
    let phone = phone_possible(&*core);
    // Without a terminal: Touch ID or the Mac password (#1112), or the
    // owner's phone with --json (D9).
    if !terminal && !touch_id_here(&dir) && !(json_out && phone) {
        return Err(err(ExitKind::Denied, NEEDS_A_PERSON));
    }
    // A daemon on Unix answers on its control socket. Windows has none yet:
    // the approval is checked here, and the daemon there clears lockdown at
    // its next start.
    let daemon = cfg!(unix) && crate::daemon_running();
    // The challenge: the daemon's, or this process's own when none runs.
    let (nonce, device) = if daemon {
        // A challenge for the phone lives as long as the ask (D4, v1.1).
        let key = if phone { "lockdown-challenge-ask" } else { "lockdown-challenge" };
        let v = match crate::ctl::try_reconfigure_to(key, None).await {
            DaemonReply::Answered(v) => v,
            DaemonReply::Refused(why) => return Err(err(ExitKind::Denied, format!("refused: the daemon gave no challenge: {why}"))),
            DaemonReply::NoAnswer(why) => return Err(no_daemon_answer(why)),
        };
        let nonce: [u8; 32] = hex::decode(v["nonce"].as_str().unwrap_or_default())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| err(ExitKind::Denied, "the daemon gave no challenge to approve (too many may be pending; try again in two minutes)"))?;
        let device: [u8; 32] = hex::decode(v["device"].as_str().unwrap_or_default())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| err(ExitKind::Denied, "the daemon did not name this device"))?;
        (nonce, device)
    } else {
        let device = crate::overlay::overlay_pubkey_bytes()?;
        let nonce = filament_peerloop::access_gate::new_lockdown_challenge()
            .ok_or_else(|| err(ExitKind::Denied, "too many approvals are pending; try again in two minutes"))?;
        (nonce, device)
    };
    let message = filament_peerloop::access_gate::lockdown_off_message(&nonce, &device);
    // This process's own challenge lives 2 minutes: too short for a phone
    // (D4), so without a daemon the phone is not asked.
    let payload = tunlion_objects::AskPayload::LockdownOff { challenge: nonce, device };
    // The prompt names this device as a sentence does: "this Mac".
    let here = crate::forward_view::this_machine();
    let (signer, sig) = if daemon || !phone {
        approve(&dir, &message, here, terminal, &*core, payload, None)?
    } else {
        sign_approval(&dir, &message, here, terminal)?
    };
    let approval = approval_json(&signer, &sig, &nonce);
    let refused = if daemon {
        match crate::ctl::try_reconfigure_with("lockdown", Some("off"), Some(&approval)).await {
            DaemonReply::Answered(_) => None,
            DaemonReply::Refused(why) => Some(why),
            DaemonReply::NoAnswer(why) => return Err(no_daemon_answer(why)),
        }
    } else {
        approve_here(Some(&approval), None).err()
    };
    if let Some(why) = refused {
        return Err(err(ExitKind::Denied, format!("refused: lockdown stays on: {why}")));
    }
    if json_out {
        crate::ui::json_out(&done_json(None));
        return Ok(());
    }
    crate::render::lockdown_global_off(STILL_LOCKED_NOTE);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunlion_objects::CredKind;

    fn cred(kind: CredKind, key: PublicKey) -> CredentialSummary {
        CredentialSummary {
            kind,
            rank: kind.rank(),
            label: "k".into(),
            key_hex: hex::encode(&key.key),
            alg: "ed25519",
            held_on: None,
            key,
            live: true,
            removed: false,
            state: "live",
        }
    }

    /// The phrase (a person types it) approves; the owner key held in a file
    /// does not, though its signature verifies; a signature over another
    /// challenge or another device does not; an unknown key does not.
    #[test]
    fn only_a_credential_that_needs_a_person_approves() {
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let file_kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        use ring::signature::KeyPair;
        let file_pk = PublicKey::ed25519(file_kp.public_key().as_ref().try_into().unwrap());
        let creds = [cred(CredKind::Phrase, sk.public_key()), cred(CredKind::Device, file_pk.clone())];
        let v = tunlion_objects::Ed25519;
        let nonce = [3; 32];
        let msg = filament_peerloop::access_gate::lockdown_off_message(&nonce, &[1; 32]);
        let by_phrase = approval_json(&sk.public_key(), &sk.sign(&msg), &nonce);
        assert_eq!(check_approval(&creds, &v, &msg, &by_phrase), Ok(()));
        let by_file = approval_json(&file_pk, file_kp.sign(&msg).as_ref(), &nonce);
        let e = check_approval(&creds, &v, &msg, &by_file).unwrap_err();
        assert!(e.contains("held in a file does not count"), "{e}");
        let other = filament_peerloop::access_gate::lockdown_off_message(&nonce, &[2; 32]);
        assert!(check_approval(&creds, &v, &other, &by_phrase).is_err(), "another device's message");
        assert!(check_approval(&creds[1..], &v, &msg, &by_phrase).is_err(), "a key this mesh does not hold");
        assert_eq!(approval_nonce(&by_phrase), Some(nonce));
    }

    /// The record check uses only a certificate this owner signed: a
    /// self-certificate, another owner's certificate, an expired one or a
    /// tampered one names nothing.
    #[test]
    fn the_record_key_comes_only_from_a_verified_certificate() {
        use ring::signature::KeyPair;
        let now = crate::identity::now_secs();
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        let other = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap();
        let owner_pub = owner.public_key().as_ref().try_into().unwrap();
        let device = [7u8; 32];
        let mine = filament_id::DeviceCert::certify_with(&owner, device, now, 3600).unwrap();
        assert_eq!(verified_record_key(Some(&mine), Some(&owner_pub), now), Some(device));
        let theirs = filament_id::DeviceCert::certify_with(&other, device, now, 3600).unwrap();
        assert_eq!(verified_record_key(Some(&theirs), Some(&owner_pub), now), None, "another owner's certificate");
        let kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[5; 32]).unwrap();
        let selfish = filament_id::DeviceCert::self_certify(&kp, now, 3600).unwrap();
        assert!(selfish.verify(now).is_ok(), "premise: a self-certificate verifies against itself");
        assert_eq!(verified_record_key(Some(&selfish), Some(&owner_pub), now), None, "a self-certificate");
        let self_key: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        assert_eq!(verified_record_key(Some(&selfish), Some(&self_key), now), None, "a self-certificate, even as owner");
        let mut forged = mine.clone();
        forged.device_pub = [6; 32];
        assert_eq!(verified_record_key(Some(&forged), Some(&owner_pub), now), None, "an unsigned key names nothing");
        assert_eq!(verified_record_key(Some(&mine), Some(&owner_pub), now + 3600), None, "expired");
        assert_eq!(verified_record_key(Some(&mine), None, now), None, "no owner known");
        assert_eq!(verified_record_key(None, Some(&owner_pub), now), None);
    }

    /// A challenge relayed from another device (its key is not the one the
    /// link proved, or not the one on record) is never signed.
    #[test]
    fn a_relayed_challenge_is_never_signed() {
        let x = [1u8; 32];
        let t = [2u8; 32];
        let own = json!({ "device": hex::encode(x), "link_device": hex::encode(x) });
        let relayed = json!({ "device": hex::encode(t), "link_device": hex::encode(x) });
        assert_eq!(challenge_names(&own, &x, Some(&x)), Ok(()));
        assert_eq!(challenge_names(&own, &x, None), Ok(()));
        assert!(challenge_names(&relayed, &t, None).is_err());
        assert!(challenge_names(&own, &x, Some(&t)).is_err());
    }

    /// Without a terminal only Touch ID approves: never the phrase, never a
    /// key held in a file (no branch exists for it), and nothing at all
    /// where this device holds no Touch ID key.
    #[test]
    fn without_a_terminal_only_touch_id_approves() {
        assert_eq!(approver(false, true), Approver::TouchId);
        assert_eq!(approver(false, false), Approver::None);
        assert_eq!(approver(true, true), Approver::TouchId);
        assert_eq!(approver(true, false), Approver::Phrase);
        assert!(NEEDS_TOUCH_ID.starts_with("refused: without a terminal"));
        assert!(crate::exit_codes::classify_text(NEEDS_TOUCH_ID) == ExitKind::Denied);
    }

    /// The dispatch itself: without a terminal the phrase signer is never
    /// called, with or without Touch ID; at a terminal it is called only
    /// when there is no Touch ID key.
    #[test]
    fn without_a_terminal_the_phrase_prompt_is_never_reached() {
        use std::cell::Cell;
        for touch_id in [false, true] {
            let (t, p) = (Cell::new(0), Cell::new(0));
            let r = dispatch_approval(false, touch_id, || { t.set(t.get() + 1); Ok(1) }, || { p.set(p.get() + 1); Ok(2) });
            assert_eq!(p.get(), 0, "no terminal, touch_id={touch_id}: the phrase signer ran");
            assert_eq!(t.get(), usize::from(touch_id));
            assert_eq!(r.is_ok(), touch_id);
            if !touch_id {
                assert!(r.unwrap_err().to_string().contains("only with Touch ID"));
            }
        }
        let (t, p) = (Cell::new(0), Cell::new(0));
        let _ = dispatch_approval(true, false, || { t.set(t.get() + 1); Ok(1) }, || { p.set(p.get() + 1); Ok(2) });
        assert_eq!((t.get(), p.get()), (0, 1));
        let (t, p) = (Cell::new(0), Cell::new(0));
        let _ = dispatch_approval(true, true, || { t.set(t.get() + 1); Ok(1) }, || { p.set(p.get() + 1); Ok(2) });
        assert_eq!((t.get(), p.get()), (1, 0));
    }

    /// The prompt names the device by a plain name only; this device is
    /// "this Mac" (or this PC, this machine).
    #[test]
    fn the_prompt_names_the_device_plainly() {
        assert_eq!(prompt_name("studio"), Some("studio"));
        assert_eq!(prompt_name("work-macbook-pro.local"), Some("work-macbook-pro.local"));
        for bad in ["", "-x", ".x", "a b", "ok\nturn lockdown off on x", "x\u{202e}", &"a".repeat(64)] {
            assert_eq!(prompt_name(bad), None, "{bad:?}");
        }
        assert_eq!(approves(&crate::device_names::DeviceAddr::new(crate::forward_view::this_machine())), format!("turn lockdown off on {}", crate::forward_view::this_machine()));
    }

    /// A served session is refused before any prompt.
    #[test]
    fn a_served_session_is_refused_before_any_prompt() {
        let e = served_refusal(true, crate::settings::LOCKDOWN_REMOTE_OFF).unwrap_err().to_string();
        assert!(e.contains("never from a remote session"), "{e}");
        assert!(served_refusal(false, crate::settings::LOCKDOWN_REMOTE_OFF).is_ok());
    }

    /// Success is printed only for a reply that names the target and says
    /// its lockdown is off; a bare `ok` is not enough.
    #[test]
    fn a_bare_ok_is_not_success() {
        let t = [4u8; 32];
        assert!(off_confirmed(&json!({ "ok": true }), &t).is_err());
        assert!(off_confirmed(&json!({ "ok": true, "device": hex::encode([5u8; 32]), "lockdown": false }), &t).is_err());
        assert!(off_confirmed(&json!({ "ok": true, "device": hex::encode(t), "lockdown": true }), &t).is_err());
        assert!(off_confirmed(&json!({ "ok": false, "device": hex::encode(t), "lockdown": false }), &t).is_err());
        assert_eq!(off_confirmed(&json!({ "ok": true, "device": hex::encode(t), "lockdown": false }), &t), Ok(()));
    }

    /// A replayed approval is refused: its challenge was used up the first
    /// time, and one this process never issued is unknown.
    #[test]
    fn a_replayed_approval_is_refused() {
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let creds = [cred(CredKind::Phrase, sk.public_key())];
        let me = [1; 32];
        let nonce = filament_peerloop::access_gate::new_lockdown_challenge().unwrap();
        let msg = filament_peerloop::access_gate::lockdown_off_message(&nonce, &me);
        let approval = approval_json(&sk.public_key(), &sk.sign(&msg), &nonce);
        assert_eq!(approve_with(&approval, &creds, &me, &approval_verifier(), None), Ok(()));
        let e = approve_with(&approval, &creds, &me, &approval_verifier(), None).unwrap_err();
        assert!(e.contains("already used or expired"), "{e}");
        let unknown = approval_json(&sk.public_key(), &sk.sign(&msg), &[7; 32]);
        assert!(approve_with(&unknown, &creds, &me, &approval_verifier(), None).is_err(), "a challenge never issued");
    }

    /// An approval that does not verify never touches the challenge: the
    /// person can still approve with it afterwards.
    #[test]
    fn a_bad_approval_leaves_the_challenge_unspent() {
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let creds = [cred(CredKind::Phrase, sk.public_key())];
        let me = [1; 32];
        let nonce = filament_peerloop::access_gate::new_lockdown_challenge().unwrap();
        let other = filament_peerloop::access_gate::lockdown_off_message(&nonce, &[2; 32]);
        let bad = approval_json(&sk.public_key(), &sk.sign(&other), &nonce);
        assert!(approve_with(&bad, &creds, &me, &approval_verifier(), None).is_err());
        assert!(filament_peerloop::access_gate::lockdown_challenge_pending(&nonce, None), "a bad approval spent the challenge");
        let msg = filament_peerloop::access_gate::lockdown_off_message(&nonce, &me);
        let good = approval_json(&sk.public_key(), &sk.sign(&msg), &nonce);
        assert_eq!(approve_with(&good, &creds, &me, &approval_verifier(), None), Ok(()), "the challenge still works after a bad try");
        // Another requester never gets this device's own challenge.
        let other_nonce = filament_peerloop::access_gate::new_lockdown_challenge().unwrap();
        let other_msg = filament_peerloop::access_gate::lockdown_off_message(&other_nonce, &me);
        let by_link = approval_json(&sk.public_key(), &sk.sign(&other_msg), &other_nonce);
        assert!(approve_with(&by_link, &creds, &me, &approval_verifier(), Some("link-a")).is_err());
    }

    /// A passkey approves lockdown off only with user verification: a touch
    /// alone (a synced or software passkey with no biometric or PIN) is
    /// refused, as on the phone's ask path.
    #[test]
    fn lockdown_off_needs_user_verification() {
        use crate::owner_proof::{gen_p256, sign_webauthn_assertion};
        let (kp, comp) = gen_p256();
        let key = PublicKey { alg: tunlion_objects::Alg::P256, key: comp.to_vec() };
        let creds = [CredentialSummary { alg: "p256", ..cred(CredKind::Passkey, key.clone()) }];
        let me = [1; 32];
        let nonce = [4; 32];
        let msg = filament_peerloop::access_gate::lockdown_off_message(&nonce, &me);
        let approval = |flags: u8| {
            let a = sign_webauthn_assertion(&kp, &comp, "tunlion.autumated.com", "https://tunlion.autumated.com", &tunlion_owner_proof::challenge(&msg), flags, 1);
            let (signer, sig, _) =
                crate::owner_proof::verify_and_encode_assertion(&tunlion_owner_proof::OwnerVerifier { rp: tunlion_owner_proof::webauthn::RelyingParty::tunlion(), check: tunlion_owner_proof::webauthn::UserCheck::Presence }, &msg, &a, 0).unwrap();
            approval_json(&signer, &sig, &nonce)
        };
        assert_eq!(check_approval(&creds, &approval_verifier(), &msg, &approval(0x05)), Ok(()), "presence and verification");
        let e = check_approval(&creds, &approval_verifier(), &msg, &approval(0x01)).unwrap_err();
        assert!(e.contains("does not verify"), "a touch alone: {e}");
    }

    /// Garbage sent before the real approval spends nothing: the challenge
    /// is used up only by an approval that verified. And a challenge issued
    /// to one link is unknown to an approval arriving over another.
    #[test]
    fn garbage_before_the_real_approval_spends_nothing() {
        let nonce = filament_peerloop::access_gate::new_lockdown_challenge_for("link-a", "link-a").unwrap();
        let approval = json!({ "alg": "ed25519", "key": "00", "sig": "00", "nonce": hex::encode(nonce) });
        let bad = |_: &[u8; 32]| Err::<(), String>("the approval's signature does not verify".into());
        assert!(take_after_check(&approval, Some("link-a"), bad).unwrap_err().contains("does not verify"));
        assert!(
            filament_peerloop::access_gate::lockdown_challenge_pending(&nonce, Some("link-a")),
            "a refused approval leaves the challenge for the real one"
        );
        let mut checked = false;
        let e = take_after_check(&approval, Some("link-b"), |_| {
            checked = true;
            Ok(())
        })
        .unwrap_err();
        assert!(e.contains("already used or expired") && !checked, "another link is not even checked: {e}");
        assert_eq!(take_after_check(&approval, Some("link-a"), |n| if *n == nonce { Ok(()) } else { Err("n".into()) }), Ok(()));
        let e = take_after_check(&approval, Some("link-a"), |_| Ok(())).unwrap_err();
        assert!(e.contains("already used or expired"), "single use: {e}");
    }

    /// Without a terminal the refusal is prose with a command that carries no
    /// secret, and the prompt names the credential.
    #[test]
    fn the_words_follow_c4() {
        assert!(NEEDS_A_PERSON.starts_with("refused: turning lockdown off needs your approval"));
        assert!(crate::exit_codes::classify_text(NEEDS_A_PERSON) == ExitKind::Denied);
        assert_eq!(
            prompt_line(true),
            "Turning lockdown off needs your approval. Touch ID to continue, Esc to cancel."
        );
        assert_eq!(approves(&crate::device_names::DeviceAddr::new("desk")), "turn lockdown off on desk");
    }
}
