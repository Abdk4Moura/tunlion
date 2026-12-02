//! Owner proof for tunlion, as pure functions over bytes.
//!
//! The design is `docs/design-access.md` section 4 and `CONTRACT.md` A2, A3
//! and A11. Every kind of owner proof signs the same thing: the
//! [`challenge`] of the exact bytes being decided (one object, or a
//! [`batch::Batch`]). The confirming device computes that challenge itself from
//! the bytes it renders, so nothing it signs is taken on another device's word.
//!
//! - [`webauthn`]: passkey and security-key assertions (ES256, P-256).
//! - [`batch`]: the pending-changes batch, its canonical bytes and challenge.
//! - [`phrase`]: the recovery phrase (BIP39 English, 12 words) and its P-256
//!   signing key.
//!
//! Ranks, liveness and which signer may sign what are the access engine's
//! (`tunlion-access`); this crate only says whether a signature is good.

pub mod batch;
pub mod phrase;
pub mod webauthn;

use sha2::{Digest, Sha256};

// PROTOCOL LITERAL: frozen. Changing it changes every challenge, so every
// stored passkey assertion and phrase signature stops verifying.
const CHALLENGE_DOMAIN: &[u8] = b"tunlion/owner-proof/challenge/v1\0";

/// The 32-byte challenge owner proof signs for `message`, the canonical bytes
/// of an object or a batch.
pub fn challenge(message: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CHALLENGE_DOMAIN);
    h.update(message);
    h.finalize().into()
}

/// Why a proof, a phrase or a batch was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Bytes that do not parse: the field that failed.
    Malformed(&'static str),
    /// An RP ID that is not a plain lowercase host name.
    RpId,
    /// clientDataJSON `type` is not `webauthn.get`.
    CeremonyType,
    ChallengeMismatch,
    OriginNotAllowed,
    /// clientDataJSON says the ceremony ran in a cross-origin frame.
    CrossOrigin,
    RpIdHashMismatch,
    UserNotPresent,
    UserNotVerified,
    PublicKey,
    Signature,
    /// The authenticator's signature counter did not move forward.
    CounterRegressed { stored: u32, seen: u32 },
    /// Not 12 words of the BIP39 English list with a valid checksum.
    Phrase,
    /// The system random source failed.
    Random,
    BatchEmpty,
    BatchTooLarge,
    /// Credential changes are never batched (A2, A11).
    BatchCredential,
    BatchDuplicate,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Malformed(what) => write!(f, "malformed {what}"),
            Error::RpId => f.write_str("the RP ID is not a lowercase host name"),
            Error::CeremonyType => f.write_str("not an authentication ceremony"),
            Error::ChallengeMismatch => f.write_str("the assertion signs a different challenge"),
            Error::OriginNotAllowed => f.write_str("the assertion came from an origin that is not allowed"),
            Error::CrossOrigin => f.write_str("the assertion was made in a cross-origin frame"),
            Error::RpIdHashMismatch => f.write_str("the assertion is for a different RP ID"),
            Error::UserNotPresent => f.write_str("the authenticator did not check user presence"),
            Error::UserNotVerified => f.write_str("the authenticator did not verify the user"),
            Error::PublicKey => f.write_str("not a P-256 public key"),
            Error::Signature => f.write_str("the signature does not verify"),
            Error::CounterRegressed { stored, seen } => {
                write!(f, "signature counter went from {stored} to {seen}: the key may be cloned")
            }
            Error::Phrase => f.write_str("not a valid 12-word recovery phrase"),
            Error::Random => f.write_str("the system random source failed"),
            Error::BatchEmpty => f.write_str("a batch needs at least one item"),
            Error::BatchTooLarge => f.write_str("the batch or one of its fields is too large"),
            Error::BatchCredential => f.write_str("owner key changes are never batched"),
            Error::BatchDuplicate => f.write_str("the batch carries the same item twice"),
        }
    }
}

impl std::error::Error for Error {}
