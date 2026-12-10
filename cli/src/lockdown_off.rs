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
//! [`lockdown_off_message`]: filament_peerloop::access_gate::lockdown_off_message

use anyhow::Result;
use serde_json::{json, Value};
use tunlion_objects::{Alg, PublicKey, Verifier};

use crate::exit_codes::{err, ExitKind};
use crate::owner_proof::CredentialSummary;

/// What `set lockdown off` says without a terminal (C4: prose; no command
/// carries a secret).
pub(crate) const NEEDS_A_PERSON: &str = "refused: turning lockdown off needs your approval from a person at this device (Touch ID, Windows Hello, a security key or your recovery phrase); run `tunlion set lockdown off` at its terminal";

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
pub(crate) fn approves(device: &str) -> String {
    format!("turn lockdown off on {device}")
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

/// Verify `approval` in this process and, when it holds, turn lockdown off:
/// the challenge is used up, the settings file says off, the latch goes. The
/// challenge must be one issued to `requester` (`None`: a process on this
/// device; `Some(pid)`: the sibling on that link), and it is used up only
/// once the signature verified, so a bad approval sent first does not spend
/// the owner's. The daemon runs this for `set`; `set` runs it itself when no
/// daemon runs.
pub(crate) fn approve_here(approval: Option<&Value>, requester: Option<&str>) -> Result<(), String> {
    let approval = approval.ok_or("no approval was sent")?;
    take_after_check(approval, requester, |nonce| {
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
        let message = filament_peerloop::access_gate::lockdown_off_message(nonce, &me);
        check_approval(&creds, &tunlion_owner_proof::OwnerVerifier::tunlion(), &message, approval)
    })?;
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
fn sign_approval(dir: &std::path::Path, message: &[u8], target: &str) -> Result<(PublicKey, Vec<u8>)> {
    let verifier = tunlion_owner_proof::OwnerVerifier::tunlion();
    let touch_id = crate::touchid::available() && crate::touchid::stored_public_key(dir).is_some();
    let what = approves(target);
    crate::ui::say(&format!("  {}", prompt_line(touch_id)));
    if touch_id {
        return crate::touchid::sign_bytes(dir, message, &what, &verifier);
    }
    let words = zeroize::Zeroizing::new(crate::prompt_secret(&format!("  Recovery phrase to {what}: "))?);
    let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::parse(&words)
        .map_err(|e| err(ExitKind::Usage, format!("{e}")))?;
    let sk = phrase.signing_key();
    Ok((sk.public_key(), sk.sign(message).to_vec()))
}

/// `tunlion set lockdown off --device <name>`: turn lockdown off on another
/// of the owner's own devices, approving here. The target verifies the
/// approval against its own owner credentials.
pub(crate) async fn run_remote(device: &str, json_out: bool) -> Result<()> {
    if json_out || !crate::interactive_allowed() || !std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        return Err(err(ExitKind::Denied, NEEDS_A_PERSON_REMOTE));
    }
    if !crate::daemon_running() {
        return Err(err(
            ExitKind::Unreachable,
            format!("reaching {device} goes through this device's daemon, which is not running:  tunlion up"),
        ));
    }
    let asked = crate::ctl::try_remote_lockdown(device, None)
        .await
        .ok_or_else(|| err(ExitKind::Unreachable, "this device's daemon did not answer on its control socket"))?;
    let refused = |v: &Value| v["refused"].as_str().or_else(|| v["err"].as_str()).map(str::to_string);
    if asked["ok"].as_bool() != Some(true) {
        let why = refused(&asked).unwrap_or_else(|| "no answer".into());
        return Err(err(ExitKind::Denied, format!("refused: {device} gave no challenge: {why}")));
    }
    let nonce: [u8; 32] = hex::decode(asked["nonce"].as_str().unwrap_or_default())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| err(ExitKind::Denied, format!("{device} gave no challenge to approve")))?;
    let target: [u8; 32] = hex::decode(asked["device"].as_str().unwrap_or_default())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| err(ExitKind::Denied, format!("{device} did not name its key")))?;
    // Sign only for the device named: its key must be the one the link to it
    // proved and, where this device has a record of it, that record's key. A
    // sibling relaying another device's challenge is refused here too.
    let owner = crate::load_owner_key()
        .map(|k| k.public_key_bytes())
        .or_else(|| crate::identity_flow::local_device_cert().map(|c| c.user_pub));
    let recorded = verified_record_key(
        crate::device_view::device_cert_for(device).as_ref(),
        owner.as_ref(),
        crate::identity::now_secs(),
    );
    if let Err(why) = challenge_names(&asked, &target, recorded.as_ref()) {
        return Err(err(ExitKind::Denied, format!("refused: nothing was signed: {why}")));
    }
    let message = filament_peerloop::access_gate::lockdown_off_message(&nonce, &target);
    let (signer, sig) = sign_approval(&crate::settings::config_dir(), &message, device)?;
    let approval = approval_json(&signer, &sig, &nonce);
    let done = crate::ctl::try_remote_lockdown(device, Some(&approval))
        .await
        .ok_or_else(|| err(ExitKind::Unreachable, "this device's daemon did not answer on its control socket"))?;
    if let Err(why) = off_confirmed(&done, &target) {
        let why = refused(&done).unwrap_or(why);
        return Err(err(ExitKind::Denied, format!("refused: lockdown stays on on {device}: {why}")));
    }
    crate::ui::say(&format!(
        "{} lockdown on {device}: on {} off",
        crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok()),
        crate::ui::glyph_arrow()
    ));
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

/// `tunlion set lockdown off --device` without a terminal.
pub(crate) const NEEDS_A_PERSON_REMOTE: &str = "refused: turning lockdown off on another of your devices needs your approval from a person at this device (Touch ID or your recovery phrase); run the same command at its terminal";

/// `tunlion set lockdown off` while lockdown is on.
pub(crate) async fn run(json_out: bool) -> Result<()> {
    if json_out || !crate::interactive_allowed() || !std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        return Err(err(ExitKind::Denied, NEEDS_A_PERSON));
    }
    // A daemon on Unix answers on its control socket. Windows has none yet:
    // the approval is checked here, and the daemon there clears lockdown at
    // its next start.
    let daemon = cfg!(unix) && crate::daemon_running();
    // The challenge: the daemon's, or this process's own when none runs.
    let (nonce, device) = if daemon {
        let v = crate::ctl::try_reconfigure_to("lockdown-challenge", None)
            .await
            .ok_or_else(|| err(ExitKind::Unreachable, "the running daemon did not answer on its control socket"))?;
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
    let (signer, sig) = sign_approval(&crate::settings::config_dir(), &message, &crate::display_name())?;
    let approval = approval_json(&signer, &sig, &nonce);
    let refused = if daemon {
        let v = crate::ctl::try_reconfigure_with("lockdown", Some("off"), Some(&approval))
            .await
            .ok_or_else(|| err(ExitKind::Unreachable, "the running daemon did not answer on its control socket"))?;
        v["refused"].as_str().map(str::to_string)
    } else {
        approve_here(Some(&approval), None).err()
    };
    if let Some(why) = refused {
        return Err(err(ExitKind::Denied, format!("refused: lockdown stays on: {why}")));
    }
    crate::ui::say(&format!(
        "{} lockdown: on {} off (global)",
        crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok()),
        crate::ui::glyph_arrow()
    ));
    crate::ui::say(&format!("  {}", crate::ui::paint(crate::ui::Tone::Dim, STILL_LOCKED_NOTE)));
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
        let owner = crate::identity::UserKey::from_seed(&[1; 32]).unwrap();
        let other = crate::identity::UserKey::from_seed(&[2; 32]).unwrap();
        let owner_pub = owner.public_key_bytes();
        let device = [7u8; 32];
        let mine = filament_id::DeviceCert::certify(&owner, device, now, 3600).unwrap();
        assert_eq!(verified_record_key(Some(&mine), Some(&owner_pub), now), Some(device));
        let theirs = filament_id::DeviceCert::certify(&other, device, now, 3600).unwrap();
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
        let nonce = filament_peerloop::access_gate::new_lockdown_challenge().unwrap();
        let approval = json!({ "alg": "ed25519", "key": "00", "sig": "00", "nonce": hex::encode(nonce) });
        assert!(filament_peerloop::access_gate::take_lockdown_challenge(&nonce, None));
        let e = approve_here(Some(&approval), None).unwrap_err();
        assert!(e.contains("already used or expired"), "{e}");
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
        assert_eq!(approves("desk"), "turn lockdown off on desk");
    }
}
