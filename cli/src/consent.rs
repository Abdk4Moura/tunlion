//! THE one door for an owner signature: no owner object (and no owner
//! approval's bytes) is signed without a [`Consent`], and a `Consent` is made
//! only here, by the paths that really ask a person:
//!
//! - [`at_terminal`] and [`terminal_pick`]: a yes or a pick typed at an
//!   interactive terminal (stdin a TTY, not opted out);
//! - [`primary_device_flag`]: `--primary-device` given on the command line,
//!   exactly where it signs today. The ceremony's commands take it only at a
//!   terminal (`owner_sign::mode` queues every run without one); the
//!   `sign_blocking` paths (`join-key revoke`, a local `owner add`) take the
//!   flag alone, with or without a terminal, at rank 1 only;
//! - [`ask_program`]: the person at the program that ran this command (the
//!   desktop window) answering its `confirm` event for a code join. A
//!   program's word is one stdin line nothing authenticates, so it is taken
//!   for that one thing only: the owner key signs the join's `Enrol` with
//!   it and nothing else ([`software_key_allows`]);
//! - [`typed_phrase`], [`piped_phrase`], [`phrase_in_hand`]: the recovery
//!   phrase;
//! - [`os_unlock`]: Touch ID, the macOS password dialog, Windows Hello, a
//!   security key or a passkey assertion, each asking the person itself at
//!   the signature;
//! - [`phone`]: the owner's phone, which asks its person before it signs.
//!
//! `--yes` makes none: with it the named proof (the phrase on stdin, an
//! assertion) is the consent, as before.
//!
//! The fields are private to this module, so a `Consent` cannot be written
//! anywhere else; the keys held in software (the owner key file, rank 1, and
//! the phrase, rank 3) are reachable only as an [`OwnerKey`], whose one
//! signing method takes a `Consent`, and the hardware signers take one too.
//! `crates/tunlion-source-guards/tests/owner_consent_guard.rs` holds the rest:
//! who may call each constructor, and that nothing else reads the key
//! material.
//!
//! Every constructor first refuses inside a remote session
//! ([`refuse_remote`]): an owner action is not taken from a shell, exec or
//! web shell a tunlion daemon serves to another device, whatever the
//! terminal, the flags or the phrase. That is an accident guard, not a
//! boundary: it stops approving from the wrong place, and a peer casually
//! raising an owner prompt; code running as the account can get around it
//! (`served_procs::in_served_session` lists how), as it can read the owner
//! key file. A `tunlion ssh` login reaches the device's own sshd with the
//! account's own credentials and is not a served session. The built-in ssh
//! server (`ssh_server`) spawns through the exec and PTY paths, so what it
//! starts records its root (`served_procs::record_root`) and carries the
//! marker (`served_procs::hand_out_marker`) like exec and shell
//! (`ssh_host::tests`).

use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use tunlion_objects::{Credential, DeviceKey, Object, PublicKey, Signed};
use tunlion_owner_proof::phrase::{PhraseKey, RecoveryPhrase};
use zeroize::Zeroizing;

use crate::exit_codes::{err, ExitKind};

// ------------------------------------------------------- remote sessions --

/// The one sentence an owner action says inside a remote session.
pub(crate) const REMOTE_REFUSAL: &str = "Owner actions are not taken from a remote session; approve on one of your devices.";

/// Where the servers of this config directory record their served sessions
/// (`served_procs::ROOTS_DIR`).
pub(crate) fn served_dir() -> PathBuf {
    crate::settings::config_dir().join(filament_peerloop::served_procs::ROOTS_DIR)
}

/// Whether this process runs in a session a tunlion daemon of this config
/// directory serves to another device: the one rule,
/// `served_procs::in_served_session`. Every "served session" question in the
/// CLI asks here.
pub(crate) fn remote_session() -> bool {
    filament_peerloop::served_procs::this_process_served_blocking(&served_dir())
}

/// Refuse when `remote`, with [`REMOTE_REFUSAL`]. Pure.
pub(crate) fn refusal(remote: bool) -> Result<()> {
    if remote {
        return Err(err(ExitKind::Denied, REMOTE_REFUSAL));
    }
    Ok(())
}

/// [`refusal`] for this process. Owner commands call it before anything is
/// shown or queued; every constructor below calls it too.
pub(crate) fn refuse_remote() -> Result<()> {
    refusal(remote_session())
}

// ---------------------------------------------------------------- consent --

/// A person's consent to one owner signature in this run. Made only by the
/// constructors of this module.
#[derive(Debug)]
pub(crate) struct Consent {
    way: Way,
}

/// How the person consented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Way {
    /// A yes or a pick at an interactive terminal.
    Terminal,
    /// `--primary-device` on the command line.
    PrimaryDeviceFlag,
    /// The person at the program (the desktop window) said yes to it.
    Program,
    /// The recovery phrase.
    Phrase,
    /// An OS or hardware prompt that asks at the signature itself.
    OsUnlock,
    /// The owner's phone.
    Phone,
}

impl Consent {
    pub(crate) fn way(&self) -> Way {
        self.way
    }

    /// This consent, when it is one a hardware signer (`OsUnlock`) or the
    /// phone (`Phone`) may act on.
    pub(crate) fn require(&self, way: Way) -> Result<()> {
        if self.way != way {
            return Err(err(ExitKind::Denied, format!("refused: this signature needs consent by {way:?}, not {:?}; nothing was signed", self.way)));
        }
        Ok(())
    }
}

/// Ask `question` at this process's terminal. `Some` on yes, `None` on no.
/// Refused in a remote session and without an interactive terminal.
pub(crate) fn at_terminal(question: &str, default_yes: bool) -> Result<Option<Consent>> {
    terminal_gate()?;
    Ok(crate::owner_proof::confirm_yes_no(question, default_yes)?.then_some(Consent { way: Way::Terminal }))
}

/// A choice the person makes at this process's terminal (a picker row),
/// with the consent it carries. Refused as [`at_terminal`] is.
pub(crate) fn terminal_pick<T>(pick: impl FnOnce() -> Result<T>) -> Result<(T, Consent)> {
    terminal_gate()?;
    Ok((pick()?, Consent { way: Way::Terminal }))
}

fn terminal_gate() -> Result<()> {
    refuse_remote()?;
    if !crate::policy::interactive_allowed() {
        return Err(err(ExitKind::Usage, "this confirmation needs a person at an interactive terminal"));
    }
    Ok(())
}

/// `--primary-device` given on the command line: the owner key held here
/// signs without its own question, where the command lets it sign at all.
pub(crate) fn primary_device_flag(auth: &crate::cli_def::OwnerAuthArgs) -> Result<Option<Consent>> {
    refuse_remote()?;
    Ok(auth.owner_device.then_some(Consent { way: Way::PrimaryDeviceFlag }))
}

/// Ask the person at the program holding this process's stdin (the desktop
/// window): `emit` writes the `confirm` event; the first answer line after it
/// decides, and a stdin that ends first is a no.
pub(crate) fn ask_program(emit: impl FnOnce()) -> Result<Option<Consent>> {
    refuse_remote()?;
    Ok(crate::program_stdin::heard().ask(emit).then_some(Consent { way: Way::Program }))
}

/// The recovery phrase typed at a hidden prompt.
pub(crate) fn typed_phrase(prompt: &str) -> Result<(OwnerKey, Consent)> {
    refuse_remote()?;
    let words = Zeroizing::new(crate::prompt_secret(prompt)?);
    let phrase = RecoveryPhrase::parse(&words).map_err(|e| err(ExitKind::Usage, format!("{e}")))?;
    Ok(phrase_pair(&phrase))
}

/// The recovery phrase from `--phrase-file -`: one hidden line at a
/// terminal, the whole stream from a pipe.
pub(crate) fn piped_phrase(source: &str) -> Result<(OwnerKey, Consent)> {
    refuse_remote()?;
    Ok(phrase_pair(&read_phrase_input(source)?))
}

/// [`piped_phrase`]'s reading, for a caller that needs the words themselves
/// (setup's resume compares the phrase before it signs with it).
pub(crate) fn read_phrase_input(source: &str) -> Result<RecoveryPhrase> {
    use std::io::{IsTerminal, Read};
    crate::owner_proof::phrase_source_stdin_only(source).map_err(|e| err(ExitKind::Usage, e))?;
    let raw = match crate::owner_proof::phrase_read(std::io::stdin().is_terminal()) {
        crate::owner_proof::PhraseRead::HiddenLine => Zeroizing::new(crate::prompt_secret("  Enter 12-word recovery phrase: ")?),
        crate::owner_proof::PhraseRead::ToEnd => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s).context("read recovery phrase from stdin")?;
            Zeroizing::new(s)
        }
    };
    RecoveryPhrase::parse(&raw).map_err(|e| err(ExitKind::Usage, format!("{e}")))
}

/// A phrase this run already holds (read, typed or made by setup).
pub(crate) fn phrase_in_hand(phrase: &RecoveryPhrase) -> Result<(OwnerKey, Consent)> {
    refuse_remote()?;
    Ok(phrase_pair(phrase))
}

fn phrase_pair(phrase: &RecoveryPhrase) -> (OwnerKey, Consent) {
    (OwnerKey(Held::Phrase(phrase.signing_key())), Consent { way: Way::Phrase })
}

/// The public key `phrase` signs as. Reads no secret out of this module.
pub(crate) fn phrase_public(phrase: &RecoveryPhrase) -> PublicKey {
    phrase.signing_key().public_key()
}

/// An OS or hardware prompt is about to ask the person (Touch ID, the macOS
/// password dialog, Windows Hello, a security key), or a passkey assertion
/// made by one is given: the signer it is passed to asks, or checks, itself.
pub(crate) fn os_unlock() -> Result<Consent> {
    refuse_remote()?;
    Ok(Consent { way: Way::OsUnlock })
}

/// The owner's phone is asked; it asks its person before it signs.
pub(crate) fn phone() -> Result<Consent> {
    refuse_remote()?;
    Ok(Consent { way: Way::Phone })
}

// ------------------------------------------------------- keys in software --

/// An owner key held in software: this device's owner key file (rank 1) or
/// the recovery phrase's key (rank 3). It signs only with a [`Consent`].
pub(crate) struct OwnerKey(Held);

enum Held {
    File(Ed25519KeyPair),
    Phrase(PhraseKey),
}

/// Which consents may sign what with which key held in software (`object`:
/// `None` for an approval's bytes). A hardware prompt or the phone signs
/// with its own key, never with these. A program's word (the desktop
/// window's yes, one unauthenticated stdin line) is taken only for the one
/// thing it was asked: a code join's Enrol. Pure.
pub(crate) fn software_key_allows(phrase: bool, way: Way, object: Option<&Object>) -> bool {
    match (phrase, way) {
        (true, Way::Phrase) => true,
        (false, Way::Terminal | Way::PrimaryDeviceFlag) => true,
        (false, Way::Program) => matches!(object, Some(Object::Enrol { .. })),
        _ => false,
    }
}

impl OwnerKey {
    pub(crate) fn public(&self) -> PublicKey {
        match &self.0 {
            Held::File(kp) => PublicKey::ed25519(kp.public_key().as_ref().try_into().expect("Ed25519 public key is 32 bytes")),
            Held::Phrase(k) => k.public_key(),
        }
    }

    fn raw_sign(&self, m: &[u8]) -> Vec<u8> {
        match &self.0 {
            Held::File(kp) => kp.sign(m).as_ref().to_vec(),
            Held::Phrase(k) => k.sign(m).to_vec(),
        }
    }

    fn check(&self, consent: &Consent, object: Option<&Object>) -> Result<()> {
        if !software_key_allows(matches!(self.0, Held::Phrase(_)), consent.way, object) {
            return Err(err(ExitKind::Denied, format!("refused: consent by {:?} does not let this key sign; nothing was signed", consent.way)));
        }
        Ok(())
    }

    /// THE signer for an owner object with a key held in software.
    pub(crate) fn sign(&self, object: Object, consent: &Consent) -> Result<Signed> {
        self.check(consent, Some(&object))?;
        Ok(Signed::sign(object, self.public(), |m| self.raw_sign(m)))
    }

    /// [`OwnerKey::sign`] for an approval's bytes (lockdown off).
    pub(crate) fn sign_bytes(&self, message: &[u8], consent: &Consent) -> Result<(PublicKey, Vec<u8>)> {
        self.check(consent, None)?;
        Ok((self.public(), self.raw_sign(message)))
    }

    /// The key's own declaration of the credential that records it (the
    /// same `CredAdd`, signed by the key it names). It proves the key is
    /// held and grants nothing, so it needs no consent; anything else is
    /// refused.
    pub(crate) fn declare_self(&self, object: Object) -> Option<Signed> {
        match &object {
            Object::CredAdd { cred } if cred.key == self.public() => Some(Signed::sign(object, self.public(), |m| self.raw_sign(m))),
            _ => None,
        }
    }

    /// A new owner key file's enrolment of the device that holds it, under
    /// the name that device already has, signed by the new key. The
    /// credential (`cred`, just signed with consent) already says the device
    /// is the owner's; this re-states it under the new key and grants
    /// nothing more.
    pub(crate) fn enrol_holder(&self, cred: &Credential, name: String) -> Option<Signed> {
        let device: DeviceKey = cred.held_on?;
        (cred.key == self.public() && matches!(self.0, Held::File(_)))
            .then(|| Signed::sign(Object::Enrol { device, until: None, name: Some(name) }, self.public(), |m| self.raw_sign(m)))
    }
}

/// This device's owner key file, when it is the owner key this device signs
/// with (`owner_authority::owner_device_signer_for`).
pub(crate) fn file_key_here(config_dir: &Path, ps: &filament_peerloop::access_store::PersistentAccessStore, self_dev: Option<&DeviceKey>) -> Option<OwnerKey> {
    filament_peerloop::owner_authority::owner_device_signer_for(config_dir, ps, self_dev?).map(|kp| OwnerKey(Held::File(kp)))
}

/// The owner key file on disk, whatever the store says of it.
pub(crate) fn file_key_on_disk_blocking(config_dir: &Path) -> Result<OwnerKey> {
    let path = crate::owner_proof::owner_device_key_path(config_dir);
    let raw = Zeroizing::new(std::fs::read(&path).with_context(|| format!("owner key not found at {}", path.display()))?);
    let kp = Ed25519KeyPair::from_pkcs8(&raw).map_err(|_| anyhow!("corrupt owner key at {}", path.display()))?;
    Ok(OwnerKey(Held::File(kp)))
}

/// A new owner key file's key, and its PKCS#8 bytes to write.
pub(crate) fn new_file_key() -> Result<(OwnerKey, Zeroizing<Vec<u8>>)> {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow!("generate owner key"))?;
    let bytes = Zeroizing::new(pkcs8.as_ref().to_vec());
    let kp = Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| anyhow!("parse generated owner key"))?;
    Ok((OwnerKey(Held::File(kp)), bytes))
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Consents for unit tests only: this module is compiled into test
    //! builds alone, and the guard keeps production code from naming it.
    use super::*;

    pub(crate) fn consent(way: Way) -> Consent {
        Consent { way }
    }

    pub(crate) fn phrase_key(phrase: &RecoveryPhrase) -> OwnerKey {
        phrase_pair(phrase).0
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::consent;
    use super::*;

    fn verifies(s: &Signed) -> bool {
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &s.signer.key).verify(&s.signing_bytes(), &s.sig).is_ok()
    }

    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    /// The file key signs after a person at a terminal, the flag or the
    /// program's person; the phrase key after the phrase; neither after an
    /// OS prompt's or the phone's consent, which sign with their own keys.
    #[test]
    fn each_key_in_software_signs_only_after_its_consents() {
        let enrol = Object::Enrol { device: [3; 32], until: None, name: None };
        let freeze = Object::Freeze { device: [1; 32] };
        for way in [Way::Terminal, Way::PrimaryDeviceFlag, Way::Program, Way::Phrase, Way::OsUnlock, Way::Phone] {
            assert_eq!(software_key_allows(false, way, Some(&freeze)), matches!(way, Way::Terminal | Way::PrimaryDeviceFlag), "file key, {way:?}");
            assert_eq!(software_key_allows(false, way, Some(&enrol)), matches!(way, Way::Terminal | Way::PrimaryDeviceFlag | Way::Program), "file key, enrol, {way:?}");
            assert_eq!(software_key_allows(true, way, Some(&freeze)), way == Way::Phrase, "phrase key, {way:?}");
        }
        let (file, _) = new_file_key().unwrap();
        // A program's yes signs the code join's Enrol and nothing else.
        assert!(file.sign(enrol, &consent(Way::Program)).is_ok());
        assert!(file.sign(freeze.clone(), &consent(Way::Program)).is_err());
        assert!(file.sign_bytes(b"lockdown off", &consent(Way::Program)).is_err());
        let obj = freeze;
        let s = file.sign(obj.clone(), &consent(Way::Terminal)).unwrap();
        assert!(verifies(&s) && s.signer == file.public());
        assert!(file.sign(obj.clone(), &consent(Way::OsUnlock)).is_err());
        assert!(file.sign(obj.clone(), &consent(Way::Phone)).is_err());
        assert!(file.sign(obj.clone(), &consent(Way::Phrase)).is_err());
        let phrase = RecoveryPhrase::parse(WORDS).unwrap();
        let (pk, c) = phrase_pair(&phrase);
        assert_eq!(c.way(), Way::Phrase);
        assert!(verifies(&pk.sign(obj.clone(), &c).unwrap()));
        assert!(pk.sign(obj, &consent(Way::Terminal)).is_err());
        assert_eq!(pk.public(), phrase_public(&phrase));
    }

    /// A key's self-declaration is the one object it signs without consent,
    /// and only for itself.
    #[test]
    fn a_key_declares_only_itself_without_consent() {
        let (file, _) = new_file_key().unwrap();
        let mine = Credential { kind: tunlion_objects::CredKind::Device, key: file.public(), label: "x".into(), held_on: Some([2; 32]) };
        let other = Credential { key: PublicKey::ed25519([9; 32]), ..mine.clone() };
        assert!(file.declare_self(Object::CredAdd { cred: mine.clone() }).is_some());
        assert!(file.declare_self(Object::CredAdd { cred: other.clone() }).is_none());
        assert!(file.declare_self(Object::Freeze { device: [1; 32] }).is_none());
        let e = file.enrol_holder(&mine, "laptop".into()).unwrap();
        assert!(matches!(e.object, Object::Enrol { device, until: None, .. } if device == [2; 32]));
        assert!(file.enrol_holder(&other, "laptop".into()).is_none());
    }

    #[test]
    fn a_remote_session_is_refused_in_one_sentence() {
        let e = refusal(true).unwrap_err();
        assert_eq!(format!("{e:#}"), REMOTE_REFUSAL);
        assert!(refusal(false).is_ok());
    }

    #[test]
    fn hardware_and_phone_consents_are_checked_by_way() {
        assert!(consent(Way::OsUnlock).require(Way::OsUnlock).is_ok());
        assert!(consent(Way::Terminal).require(Way::OsUnlock).is_err());
        assert!(consent(Way::Phone).require(Way::Phone).is_ok());
    }
}
