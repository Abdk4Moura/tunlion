//! The recovery phrase: 12 words of the BIP39 English list (128 bits of
//! entropy and a 4-bit checksum), and the Ed25519 signing key it derives.
//!
//! Derivation, deterministic and frozen:
//!
//! 1. `seed = PBKDF2-HMAC-SHA512(phrase, "mnemonic", 2048)`, the BIP39 seed
//!    with an empty passphrase;
//! 2. `key seed = HKDF-SHA256(salt = "tunlion/owner-proof/phrase-key/v1",
//!    ikm = seed, info = "ed25519 signing key", L = 32)`, an RFC 8032 Ed25519
//!    private key.
//!
//! The key is a `phrase` credential in `tunlion-objects` (algorithm
//! `ed25519`), so its signatures are plain Ed25519 over an object's signed
//! bytes, which already carry the `tunlion/object/v1\0` domain, and
//! `tunlion_objects::Ed25519` verifies them. `vectors/gen_vectors.py`
//! reimplements the derivation and the signature independently.
//!
//! The phrase is never stored. The caller holds it only for the ceremony.

use bip39::{Language, Mnemonic};
use hkdf::Hkdf;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::Sha256;
use tunlion_objects::PublicKey;
use zeroize::{Zeroize, Zeroizing};

use crate::Error;

// PROTOCOL LITERALS: frozen. Changing one makes every phrase derive a
// different key, so a phrase on paper would stop being an owner key.
const KEY_SALT: &[u8] = b"tunlion/owner-proof/phrase-key/v1";
const KEY_INFO: &[u8] = b"ed25519 signing key";

pub const WORDS: usize = 12;

/// What is wrong with typed recovery words, so a restore can say which part
/// to look at instead of "not a valid phrase". Positions are 1-based.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhraseProblem {
    /// Not twelve words.
    Count(usize),
    /// A word that is not on the word list.
    UnknownWord(usize),
    /// Every word is on the list, but the twelve fail the phrase's own
    /// checksum: one is wrong or two are swapped.
    Checksum,
}

/// Check typed words the way restore reads them (case and runs of whitespace
/// do not matter): the count, each word against the list, then the checksum
/// over the full phrase. `Ok` means [`RecoveryPhrase::parse`] accepts it.
pub fn check(text: &str) -> Result<(), PhraseProblem> {
    // Normalised exactly as `parse` reads it: one lowercase word per space.
    let normal = Zeroizing::new(
        text.split_whitespace()
            .map(str::to_lowercase)
            .collect::<Vec<_>>()
            .join(" "),
    );
    let words: Vec<&str> =
        if normal.is_empty() { Vec::new() } else { normal.split(' ').collect() };
    if words.len() != WORDS {
        return Err(PhraseProblem::Count(words.len()));
    }
    if let Some(at) = words.iter().position(|w| Language::English.find_word(w).is_none()) {
        return Err(PhraseProblem::UnknownWord(at + 1));
    }
    match RecoveryPhrase::parse(normal.as_str()) {
        Ok(_) => Ok(()),
        Err(_) => Err(PhraseProblem::Checksum),
    }
}

/// A valid 12-word phrase. Its `Debug` does not print the words.
pub struct RecoveryPhrase {
    mnemonic: Mnemonic,
}

impl std::fmt::Debug for RecoveryPhrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryPhrase(<redacted>)")
    }
}

impl Drop for RecoveryPhrase {
    fn drop(&mut self) {
        self.mnemonic.zeroize();
    }
}

impl RecoveryPhrase {
    /// A new phrase from the system random source.
    pub fn generate() -> Result<RecoveryPhrase, Error> {
        let mut entropy = Zeroizing::new([0u8; 16]);
        getrandom::getrandom(entropy.as_mut()).map_err(|_| Error::Random)?;
        Ok(RecoveryPhrase::from_entropy(&entropy))
    }

    pub fn from_entropy(entropy: &[u8; 16]) -> RecoveryPhrase {
        let mnemonic = Mnemonic::from_entropy_in(Language::English, entropy).expect("16 bytes is a valid BIP39 entropy length");
        RecoveryPhrase { mnemonic }
    }

    /// Parse typed words: case and runs of whitespace do not matter; the words,
    /// their number and the checksum do.
    pub fn parse(text: &str) -> Result<RecoveryPhrase, Error> {
        let normal = Zeroizing::new(text.split_whitespace().map(str::to_lowercase).collect::<Vec<_>>().join(" "));
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &normal).map_err(|_| Error::Phrase)?;
        if mnemonic.word_count() != WORDS {
            return Err(Error::Phrase);
        }
        Ok(RecoveryPhrase { mnemonic })
    }

    /// The words, to show once on paper.
    pub fn words(&self) -> Vec<&'static str> {
        self.mnemonic.words().collect()
    }

    pub fn signing_key(&self) -> PhraseKey {
        let seed = Zeroizing::new(self.mnemonic.to_seed_normalized(""));
        let mut key_seed = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(KEY_SALT), seed.as_ref())
            .expand(KEY_INFO, key_seed.as_mut())
            .expect("32 bytes is a valid HKDF-SHA256 length");
        let key = Ed25519KeyPair::from_seed_unchecked(key_seed.as_ref()).expect("any 32 bytes is an Ed25519 seed");
        PhraseKey { key }
    }
}

/// The phrase's signing key, for the length of one ceremony.
pub struct PhraseKey {
    key: Ed25519KeyPair,
}

impl PhraseKey {
    /// The credential key the `Genesis` or `CredAdd` object records.
    pub fn public_key(&self) -> PublicKey {
        let raw: [u8; 32] = self.key.public_key().as_ref().try_into().expect("Ed25519 public key is 32 bytes");
        PublicKey::ed25519(raw)
    }

    /// Sign `message`, an object's signed bytes (`Signed::signing_bytes`).
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.key.sign(message).as_ref().try_into().expect("Ed25519 signature is 64 bytes")
    }
}

#[cfg(test)]
mod check_tests {
    use super::{PhraseProblem, RecoveryPhrase, check};

    /// Restore names the problem: count, the first unknown word, or the
    /// checksum over the full phrase.
    #[test]
    fn check_names_count_word_and_checksum() {
        let good = RecoveryPhrase::from_entropy(&[7u8; 16]);
        let words = good.words();
        let text = words.join(" ");
        assert_eq!(check(&text), Ok(()));
        assert_eq!(check(&format!("  {}  ", text.to_uppercase())), Ok(()));
        assert_eq!(check(&words[..11].join(" ")), Err(PhraseProblem::Count(11)));
        let mut typo = words.clone();
        typo[4] = "notaword";
        assert_eq!(check(&typo.join(" ")), Err(PhraseProblem::UnknownWord(5)));
        // A real word in the wrong place: on the list, fails the checksum.
        // Try replacements until one breaks it (15 of 16 do). Every candidate
        // must be a BIP39 word, or `check` would stop at UnknownWord instead.
        let broken = ["abandon", "ability", "able", "about", "above", "absent"]
            .iter()
            .map(|w| {
                let mut v = words.clone();
                v[11] = *w;
                v.join(" ")
            })
            .find(|t| RecoveryPhrase::parse(t).is_err())
            .expect("some last word fails the checksum");
        assert_eq!(check(&broken), Err(PhraseProblem::Checksum));
    }
}
