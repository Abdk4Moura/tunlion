//! Restore from the recovery phrase: the 12 words typed, or the QR on the
//! printed recovery sheet (the bare words, or the CLI's
//! `filament-recovery:v1:` export).
//!
//! The words are read and checked by `filament-id` (word count, the word
//! list, the phrase's own checksum), then restored exactly as `tunlion id
//! recover` does: the owner key from the words, then this device certified
//! under it (`DeviceStore::restore_identity`). No second derivation lives
//! here. A refusal is a sentence that says what happened and that nothing was
//! restored; it never repeats a word.

use filament_id::{check_recovery_phrase, normalize_recovery_input, PhraseProblem, UserKey};
use filament_peerloop::recv::store::{DeviceStore, OverlayKey};

use crate::host::CoreSettings;
use crate::{Core, CoreError};

/// Why the words are not a recovery phrase. Never carries a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RecoveryPhraseProblem {
    /// Not 12 words.
    WordCount { count: u32 },
    /// The word at `position` (from 1) is not a recovery word.
    UnknownWord { position: u32 },
    /// All 12 are recovery words, but they do not belong together: one is
    /// wrong or out of order.
    Checksum,
}

/// The result of checking words before a restore.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RecoveryPhraseCheck {
    /// `None` when the words are a whole recovery phrase.
    pub problem: Option<RecoveryPhraseProblem>,
    /// The sentence for `problem`, ready to show; `None` when there is none.
    pub message: Option<String>,
}

/// What a restore did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RestoreReceipt {
    /// The owner fingerprint the words restored (first 8 hex characters).
    pub fingerprint: String,
    /// The name this device was certified under.
    pub device_name: String,
}

impl From<PhraseProblem> for RecoveryPhraseProblem {
    fn from(p: PhraseProblem) -> Self {
        let n = |v: usize| u32::try_from(v).unwrap_or(u32::MAX);
        match p {
            PhraseProblem::WordCount(count) => Self::WordCount { count: n(count) },
            PhraseProblem::UnknownWord(position) => Self::UnknownWord { position: n(position) },
            PhraseProblem::Checksum => Self::Checksum,
        }
    }
}

/// The sentence for a phrase problem: what happened, then what it means.
pub(crate) fn problem_message(problem: RecoveryPhraseProblem) -> String {
    match problem {
        RecoveryPhraseProblem::WordCount { count: 0 } => {
            "No words were entered. Your recovery phrase is 12 words. Nothing was restored.".into()
        }
        RecoveryPhraseProblem::WordCount { count: 1 } => {
            "That is 1 word. Your recovery phrase is 12 words. Nothing was restored.".into()
        }
        RecoveryPhraseProblem::WordCount { count } => {
            format!("That is {count} words. Your recovery phrase is 12 words. Nothing was restored.")
        }
        RecoveryPhraseProblem::UnknownWord { position } => format!(
            "Word {position} is not a recovery word. Check it against your paper. Nothing was restored."
        ),
        RecoveryPhraseProblem::Checksum => "These 12 words do not belong together, so one of them is wrong or out of order. Check them against your paper. Nothing was restored.".into(),
    }
}

/// Another owner's certificate is on this device.
pub(crate) const OTHER_OWNER: &str = "This device already belongs to another owner's mesh, and these words are a different owner's. Nothing was restored.";

/// An identity is already on this device.
pub(crate) const ALREADY_HERE: &str = "This device already has an owner identity, so the words were not used. Nothing was restored.";

impl Core {
    /// Check typed or scanned words without restoring anything: 12 words,
    /// each on the word list, and the phrase's checksum. Writes nothing.
    pub fn check_recovery_phrase(&self, words: &str) -> RecoveryPhraseCheck {
        let normalized = normalize_recovery_input(words);
        match check_recovery_phrase(&normalized) {
            Ok(()) => RecoveryPhraseCheck { problem: None, message: None },
            Err(p) => {
                let problem = RecoveryPhraseProblem::from(p);
                RecoveryPhraseCheck { problem: Some(problem), message: Some(problem_message(problem)) }
            }
        }
    }

    /// Restore the owner identity from its recovery words and certify this
    /// device under it, as `tunlion id recover` does. The words are checked
    /// in full first; a refusal before the identity is restored writes
    /// nothing. If certifying this device fails after the identity was
    /// restored, the restored identity stays (the words re-derive the same
    /// key) and the error says so.
    ///
    /// Refused with `AlreadyExists` when an identity is already here, and with
    /// `Refused` when this device holds another owner's certificate. Like the
    /// CLI, recovery does not revoke a stolen device or a key it holds.
    pub fn restore_identity(&self, words: &str) -> Result<RestoreReceipt, CoreError> {
        let normalized = normalize_recovery_input(words);
        if let Err(p) = check_recovery_phrase(&normalized) {
            return Err(CoreError::Usage(problem_message(p.into())));
        }
        let store = DeviceStore::open(&self.dir);
        if UserKey::load(&store.keystore())
            .map_err(|e| CoreError::Identity(format!("{e:#}")))?
            .is_some()
        {
            return Err(CoreError::AlreadyExists);
        }
        let restored = UserKey::public_key_for_phrase(&normalized)
            .map_err(|e| CoreError::Identity(format!("{e:#}")))?;
        if store.local_cert_owner().is_some_and(|owner| owner != restored) {
            return Err(CoreError::Refused(OTHER_OWNER.into()));
        }
        let device_name = CoreSettings::load(&self.dir)
            .ok()
            .and_then(|s| s.get("name"))
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| "device".to_string());
        let device_pub = OverlayKey::new(self.dir.join("overlay.ed25519"))
            .public_key_bytes()
            .map_err(|e| CoreError::Identity(format!("{e:#}")))?;
        let user = store
            .restore_identity(&normalized, &device_name, device_pub)
            .map_err(|e| {
                // The lock-held re-check lost a race with another writer.
                if UserKey::load(&store.keystore()).ok().flatten().is_some() {
                    CoreError::Identity(ALREADY_HERE.into())
                } else {
                    CoreError::Identity(format!("{e:#}"))
                }
            })?;
        // From here the identity is written. If a crashed first-owner
        // commit left THIS phrase's Genesis in the store, completing its
        // missing Mesh/Enrol is recovery of that explicit creation, not
        // a new root: no matching Genesis, nothing is completed and the
        // phone stays rootless for adoption.
        crate::owner_key::complete_rooted_store(&self.dir, &device_pub, &normalized).map_err(|e| {
            CoreError::Identity(format!(
                "the identity was restored, but completing its rooted store failed: {e}"
            ))
        })?;
        Ok(RestoreReceipt { fingerprint: user.fingerprint(), device_name })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORDS: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const OWNER: &str = "2562276a8902accb0bff0b4f09bc8014bf10639be6734fb4c2ceda9594964205";

    fn core() -> (tempfile::TempDir, Core) {
        let dir = tempfile::tempdir().unwrap();
        let core = Core::open(dir.path().join("cfg")).unwrap();
        (dir, core)
    }

    #[test]
    fn typed_words_restore_the_owner_and_certify_this_device() {
        let (_dir, core) = core();
        let typed = "Abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about ";
        assert_eq!(core.check_recovery_phrase(typed), RecoveryPhraseCheck { problem: None, message: None });
        let receipt = core.restore_identity(typed).unwrap();
        assert_eq!(receipt.fingerprint, OWNER[..8]);
        assert_eq!(core.fingerprint().unwrap().as_deref(), Some(&OWNER[..8]));
        let store = DeviceStore::open(core.config_dir());
        let owner = store.local_cert_owner().expect("this device is certified");
        assert_eq!(hex::encode(owner), OWNER);
        let me = OverlayKey::new(core.config_dir().join("overlay.ed25519")).public_key_bytes().unwrap();
        let raw = std::fs::read_to_string(store.local_device_cert_path()).unwrap();
        let record: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let cert = filament_id::DeviceCert::from_json(&record["cert"]).unwrap();
        assert_eq!(cert.device_pub, me);
        assert!(cert.verify(filament_id::now_secs()).is_ok());
    }

    #[test]
    fn the_sheet_qr_restores_the_same_owner() {
        for scanned in [WORDS.to_string(), format!("{}{WORDS}", filament_id::RECOVERY_QR_PREFIX)] {
            let (_dir, core) = core();
            assert_eq!(core.restore_identity(&scanned).unwrap().fingerprint, OWNER[..8]);
        }
    }

    #[test]
    fn a_wrong_phrase_writes_nothing_and_says_why() {
        let (_dir, core) = core();
        let cases = [
            (WORDS.rsplit_once(' ').unwrap().0.to_string(), RecoveryPhraseProblem::WordCount { count: 11 }),
            (WORDS.replacen("abandon", "abandonx", 1), RecoveryPhraseProblem::UnknownWord { position: 1 }),
            (WORDS.replace("about", "abandon"), RecoveryPhraseProblem::Checksum),
        ];
        for (words, want) in cases {
            let check = core.check_recovery_phrase(&words);
            assert_eq!(check.problem, Some(want), "{words}");
            let message = check.message.unwrap();
            assert!(message.ends_with("Nothing was restored."), "{message}");
            assert!(!message.contains("abandon") && !message.contains('\u{2014}'), "{message}");
            assert_eq!(core.restore_identity(&words), Err(CoreError::Usage(message)));
            assert!(!core.config_dir().join("identity.ed25519").exists());
            assert!(!DeviceStore::open(core.config_dir()).local_device_cert_path().exists());
        }
    }

    #[test]
    fn an_identity_already_here_is_never_replaced() {
        let (_dir, core) = core();
        let pending = core.begin_identity().unwrap();
        let phrase = pending.phrase();
        let fingerprint = core.commit_identity(pending, &phrase).unwrap();
        assert_eq!(core.restore_identity(WORDS), Err(CoreError::AlreadyExists));
        assert_eq!(core.fingerprint().unwrap(), Some(fingerprint));
    }

    #[test]
    fn another_owners_device_is_not_taken_over() {
        let (_dir, core) = core();
        let store = DeviceStore::open(core.config_dir());
        let other = UserKey::from_seed(&[7u8; 32]).unwrap();
        let cert = filament_id::DeviceCert::certify(&other, [9u8; 32], filament_id::now_secs(), 3600).unwrap();
        store
            .write_local_device_cert_record(&serde_json::json!({ "name": "phone", "cert": cert.to_json() }))
            .unwrap();
        assert_eq!(core.restore_identity(WORDS), Err(CoreError::Refused(OTHER_OWNER.into())));
        assert!(!core.config_dir().join("identity.ed25519").exists());
    }
}
