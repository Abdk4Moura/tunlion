//! Owner proof for tunlion, as pure functions over bytes.
//!
//! The design is `docs/design-access.md` section 4 and `CONTRACT.md` A2, A3
//! and A11. Owner proof signs an object's signed bytes
//! (`tunlion_objects::Signed::signing_bytes`), one object or a batch:
//!
//! - [`webauthn`]: passkeys and security keys (`p256` credentials). The
//!   authenticator signs a WebAuthn assertion whose challenge is
//!   [`challenge`] of the signed bytes, and the object's `sig` is the
//!   [`webauthn::Assertion`] encoding.
//! - [`phrase`]: the recovery phrase (BIP39 English, 12 words) and its Ed25519
//!   key (an `ed25519` credential), signing the bytes directly.
//! - [`batch`]: the pending queue and the batch object it becomes.
//!
//! [`OwnerVerifier`] is the `tunlion_objects::Verifier` for both. Ranks,
//! liveness and which signer may sign what are `tunlion-objects`' and the
//! access engine's; this crate only says whether a signature is good.

pub mod batch;
pub mod phrase;
pub mod webauthn;

use sha2::{Digest, Sha256};
use tunlion_objects::{Alg, PublicKey, Verifier};

// PROTOCOL LITERAL: frozen. Changing it changes every challenge, so every
// stored passkey assertion stops verifying.
const CHALLENGE_DOMAIN: &[u8] = b"tunlion/owner-proof/challenge/v1\0";

/// The 32-byte WebAuthn challenge for `message`, an object's signed bytes.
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
            Error::BatchCredential => f.write_str("owner key changes are never batched"),
            Error::BatchDuplicate => f.write_str("the batch carries the same item twice"),
        }
    }
}

impl std::error::Error for Error {}

/// The `tunlion_objects::Verifier` for owner proof: `ed25519` signers (the
/// phrase, owner-device keys, devices) by plain Ed25519, `p256` signers
/// (passkeys, security keys) by [`webauthn::verify_passkey`] against a fixed
/// relying party and user check. Pure: the signature counter is not checked
/// here (see [`webauthn::next_sign_count`]).
#[derive(Clone, Debug)]
pub struct OwnerVerifier {
    pub rp: webauthn::RelyingParty,
    pub check: webauthn::UserCheck,
}

impl OwnerVerifier {
    /// Assertions for `rp` with a touch and user verification (UP and UV: a
    /// PIN, fingerprint or face as well as presence) on every signature, for
    /// every passkey and security key. The owner's decision (2026-12-08, PIN
    /// plus touch): a passkey anyone can merely touch never signs, and every
    /// device in the fleet checks it, not only the one that signed.
    pub fn new(rp: webauthn::RelyingParty) -> OwnerVerifier {
        OwnerVerifier { rp, check: webauthn::UserCheck::Verification }
    }

    /// The hosted RP ID, with a touch.
    pub fn tunlion() -> OwnerVerifier {
        OwnerVerifier::new(webauthn::RelyingParty::tunlion())
    }

}

impl Verifier for OwnerVerifier {
    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
        match key.alg {
            Alg::Ed25519 => tunlion_objects::Ed25519.verify(key, message, signature),
            Alg::P256 => webauthn::verify_passkey(&self.rp, message, signature, &key.key, self.check).is_ok(),
        }
    }

    /// A touch without verification is a policy refusal, not a broken
    /// signature: the same relying party, presence only.
    fn integrity_only(&self) -> Option<Box<dyn Verifier + Send + Sync>> {
        Some(Box::new(OwnerVerifier { rp: self.rp.clone(), check: webauthn::UserCheck::Presence }))
    }
}
