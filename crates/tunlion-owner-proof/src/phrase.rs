//! The recovery phrase: 12 words of the BIP39 English list (128 bits of
//! entropy and a 4-bit checksum), and the P-256 signing key it derives.
//!
//! Derivation, deterministic and frozen:
//!
//! 1. `seed = PBKDF2-HMAC-SHA512(phrase, "mnemonic", 2048)`, the BIP39 seed
//!    with an empty passphrase;
//! 2. for `i = 0, 1, ...`: `d = HKDF-SHA256(salt = "tunlion/owner-proof/phrase-key/v1",
//!    ikm = seed, info = "p256 signing key" || i, L = 32)`, the first `d` with
//!    `0 < d < n` is the private scalar (a retry happens with probability
//!    about 2^-32).
//!
//! A phrase signature is ECDSA P-256 with SHA-256 (RFC 6979 nonces, low S)
//! over `"tunlion/owner-proof/phrase-sig/v1\0" || challenge(message)`,
//! encoded as the 64 bytes `r || s`. `vectors/gen_vectors.py` reimplements
//! the derivation independently.
//!
//! The phrase is never stored. The caller holds it only for the ceremony.

use bip39::{Language, Mnemonic};
use hkdf::Hkdf;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::Error;

// PROTOCOL LITERALS: frozen. Changing one makes every phrase derive a
// different key, so a phrase on paper would stop being an owner key.
const KEY_SALT: &[u8] = b"tunlion/owner-proof/phrase-key/v1";
const KEY_INFO: &[u8] = b"p256 signing key";
const SIG_DOMAIN: &[u8] = b"tunlion/owner-proof/phrase-sig/v1\0";

pub const WORDS: usize = 12;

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
        let hk = Hkdf::<Sha256>::new(Some(KEY_SALT), seed.as_ref());
        for i in 0..=u8::MAX {
            let mut d = Zeroizing::new([0u8; 32]);
            let mut info = KEY_INFO.to_vec();
            info.push(i);
            hk.expand(&info, d.as_mut()).expect("32 bytes is a valid HKDF-SHA256 length");
            if let Ok(key) = SigningKey::from_bytes(d.as_ref().into()) {
                return PhraseKey { key };
            }
        }
        unreachable!("256 HKDF outputs all outside the P-256 scalar range")
    }
}

/// The phrase's signing key. Dropping it zeroizes the scalar.
pub struct PhraseKey {
    key: SigningKey,
}

impl PhraseKey {
    /// SEC1 compressed public key, 33 bytes: what the `Credential` object
    /// records for the phrase.
    pub fn public_key(&self) -> [u8; 33] {
        let p = self.key.verifying_key().to_encoded_point(true);
        p.as_bytes().try_into().expect("compressed P-256 point is 33 bytes")
    }

    /// Sign `message`, the canonical bytes of an object or a batch.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let sig: Signature = self.key.sign(&signed_bytes(message));
        let sig = sig.normalize_s().unwrap_or(sig);
        sig.to_bytes().into()
    }
}

fn signed_bytes(message: &[u8]) -> Vec<u8> {
    let mut out = SIG_DOMAIN.to_vec();
    out.extend_from_slice(&crate::challenge(message));
    out
}

/// Verify a phrase signature on `message` by the phrase whose public key is
/// `public_key_sec1`. High-S signatures are refused, so each message has one
/// valid signature encoding per key.
pub fn verify_phrase(message: &[u8], signature: &[u8], public_key_sec1: &[u8]) -> Result<(), Error> {
    let key = crate::webauthn::public_key(public_key_sec1)?;
    let sig = Signature::from_slice(signature).map_err(|_| Error::Signature)?;
    if sig.normalize_s().is_some() {
        return Err(Error::Signature);
    }
    key.verify(&signed_bytes(message), &sig).map_err(|_| Error::Signature)
}
