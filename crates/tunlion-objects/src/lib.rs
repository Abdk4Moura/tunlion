//! tunlion's signed access objects: one object format, one append-only store,
//! one verify path (docs/design-access.md sections 6, 14 and 18).
//!
//! A functional core with no I/O, no clock and no network. The access engine
//! (`tunlion-access`) decides from what this store holds; this crate decides
//! only what is well formed and properly signed.
//!
//! # The format
//!
//! Canonical CBOR as for the bootstrap card (CONTRACT.md "Bootstrap card
//! (fc1)"; RFC 8949 section 4.2.1): definite lengths, shortest integers, text
//! map keys sorted by their encoded bytes, no tags, floats or unknown keys.
//! Bytes that are not already canonical are refused, never re-normalized.
//!
//! ```text
//! envelope  { v: 1, kind: text, body: map, signer: [alg, key], sig: bytes }
//! signed    "tunlion/object/v1\0" || canonical envelope without `sig`
//! hash      SHA-256(signed)        the object's name; the signature is not in it
//! owner fp  SHA-256("tunlion/owner-fp/v1\0" || CBOR [alg, key])   the mesh ID
//! ```
//!
//! Bodies are in [`object`]. `proofs/object_vectors.py` is an independent
//! encoder; `tests/vectors.rs` replays its bytes.
//!
//! # The verify path
//!
//! [`Store::insert`]: parse (canonical, version 1, known kind and fields), the
//! signature through a pluggable [`Verifier`], then the signer's credential
//! ([`object::SignedBy`]): genesis is self-signed by a rank-2 credential whose
//! fingerprint is the store's root; owner-proof kinds need a credential the
//! store holds (rank 2 to add rank 2, remove one, or make an exception);
//! device-layer kinds need an Ed25519 device key; a redemption's joiner proof
//! must verify against a held auth key record.

pub mod cbor;
pub mod chain;
pub mod gossip;
pub mod object;
mod signed;
mod store;

pub use object::*;
#[cfg(feature = "hash-count")]
pub use signed::hash_count;
pub use signed::{Alg, Ed25519, PublicKey, Signed, Verifier, MAX_OBJECT, OBJECT_DOMAIN, VERSION};
pub use store::{Inserted, Ref, Store};

use cbor::Value;
use signed::sha256;

/// A group id fixed by a name, for tests and fixtures only: the product makes
/// ids at random ([`Object::GroupMake`]).
#[doc(hidden)]
pub fn test_group(name: &str) -> GroupId {
    let h = sha256(&[name.as_bytes()]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&h[..16]);
    id
}

pub const REDEEM_DOMAIN: &[u8] = b"tunlion/redeem/v1\0";
pub const AUTHKEY_SEED_DOMAIN: &[u8] = b"tunlion/authkey-seed/v1\0";
pub const OWNER_FP_DOMAIN: &[u8] = b"tunlion/owner-fp/v1\0";

/// Why an object was refused. [`Refusal::as_str`] is the reason the Python
/// reference gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not CBOR this format has, a wrong or missing field, an unknown kind.
    Malformed,
    /// Well formed, but not the one canonical encoding.
    NonCanonical,
    /// An envelope version other than 1.
    Version,
    /// The signature does not verify against the named signer.
    Signature,
    /// An owner-proof object from a key the store holds no credential for
    /// (yet: it may verify once the credential's object arrives).
    UnknownSigner,
    /// The signer can never sign this kind (or not yet, for rank).
    SignerNotAllowed,
    /// A redemption for an auth key the store holds no record of (yet).
    UnknownAuthKey,
    /// A redemption whose joiner proof verifies against no held record.
    RedeemProof,
    /// A batch carrying a credential change (A11).
    BatchCredential,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::Malformed => "malformed",
            Refusal::NonCanonical => "noncanonical",
            Refusal::Version => "version",
            Refusal::Signature => "signature",
            Refusal::UnknownSigner => "unknown-signer",
            Refusal::SignerNotAllowed => "signer-not-allowed",
            Refusal::UnknownAuthKey => "unknown-authkey",
            Refusal::RedeemProof => "redeem-proof",
            Refusal::BatchCredential => "batch-credential",
        }
    }
}

/// The owner fingerprint of a genesis credential: the mesh ID.
pub fn owner_fingerprint(key: &PublicKey) -> Hash {
    sha256(&[OWNER_FP_DOMAIN, &cbor::encode(&key.value())])
}

/// The Ed25519 seed an auth key's secret derives: its public half is the
/// record's `public`, and the joiner signs its redemption with it.
pub fn authkey_seed(key_id: &KeyId, secret: &[u8; 16]) -> [u8; 32] {
    sha256(&[AUTHKEY_SEED_DOMAIN, key_id, secret])
}

/// What a joiner signs to redeem an auth key: the key ID, its own device key,
/// the admitting member's nonce and the time.
pub fn redeem_bytes(key_id: &KeyId, device: &DeviceKey, nonce: u64, at: Time) -> Vec<u8> {
    let m = Value::Map(vec![
        ("key_id".into(), Value::Bytes(key_id.to_vec())),
        ("device".into(), Value::Bytes(device.to_vec())),
        ("nonce".into(), Value::Uint(nonce)),
        ("at".into(), Value::Uint(at)),
    ]);
    let mut out = REDEEM_DOMAIN.to_vec();
    out.extend(cbor::encode(&m));
    out
}
