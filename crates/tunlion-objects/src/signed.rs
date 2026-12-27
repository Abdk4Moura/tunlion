//! The envelope: one object, its signer and the signature, and the first step
//! of the verify path (bytes, then signature).

use ring::signature::{UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};

use crate::cbor::{self, Value};
use crate::object::{DeviceKey, Hash, Kind, Object};
use crate::Refusal;

/// Prefixed to the canonical envelope (without `sig`) to make the signed bytes.
pub const OBJECT_DOMAIN: &[u8] = b"tunlion/object/v1\0";
/// The only envelope version.
pub const VERSION: u64 = 1;
/// An encoded object longer than this is malformed, so a decoder has an input
/// bound before it parses anything.
pub const MAX_OBJECT: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Alg {
    /// Device keys, owner-device keys, and the recovery phrase's key: 32 bytes.
    Ed25519,
    /// Passkeys and security keys: a SEC1 compressed P-256 point, 33 bytes.
    /// No verifier here; the owner-proof work provides one (see [`Verifier`]).
    P256,
}

impl Alg {
    fn name(self) -> &'static str {
        match self {
            Alg::Ed25519 => "ed25519",
            Alg::P256 => "p256",
        }
    }
    fn key_len(self) -> usize {
        match self {
            Alg::Ed25519 => 32,
            Alg::P256 => 33,
        }
    }
}

/// A signer's public key, encoded `[alg, key]`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey {
    pub alg: Alg,
    pub key: Vec<u8>,
}

impl PublicKey {
    pub fn ed25519(key: [u8; 32]) -> PublicKey {
        PublicKey { alg: Alg::Ed25519, key: key.to_vec() }
    }
    /// The key as a device key, when it is one (Ed25519).
    pub fn device_key(&self) -> Option<DeviceKey> {
        match self.alg {
            Alg::Ed25519 => self.key.as_slice().try_into().ok(),
            Alg::P256 => None,
        }
    }
    pub fn value(&self) -> Value {
        Value::Array(vec![Value::Text(self.alg.name().into()), Value::Bytes(self.key.clone())])
    }
    pub fn from_value(v: &Value) -> Result<PublicKey, Refusal> {
        let Value::Array(xs) = v else { return Err(Refusal::Malformed) };
        let [Value::Text(alg), Value::Bytes(key)] = xs.as_slice() else { return Err(Refusal::Malformed) };
        let alg = [Alg::Ed25519, Alg::P256].into_iter().find(|a| a.name() == alg).ok_or(Refusal::Malformed)?;
        if key.len() != alg.key_len() {
            return Err(Refusal::Malformed);
        }
        Ok(PublicKey { alg, key: key.clone() })
    }
}

/// Checks one signature. This is the seam the owner-proof work plugs into.
///
/// The contract:
/// - `message` is the exact signed bytes of the object format
///   ([`Signed::signing_bytes`]: the domain prefix and the canonical envelope
///   without `sig`). A scheme that signs something derived from them (WebAuthn
///   signs `authenticatorData || SHA-256(clientDataJSON)`, whose `challenge`
///   must then be a digest of `message`) derives it from `message` itself and
///   refuses a signature whose embedded challenge differs.
/// - `signature` is opaque here; its layout belongs to `key.alg`'s scheme.
/// - Return true only for a valid signature by `key` over `message`. An
///   algorithm the verifier does not handle is false, never a panic.
/// - Pure: no clock, no I/O, no state. Origin and freshness policy, if any,
///   is fixed at construction.
///
/// [`Ed25519`] handles [`Alg::Ed25519`]. A verifier for both families
/// dispatches on `key.alg`.
pub trait Verifier {
    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> bool;

    /// The same verifier with its policy checks off: only that each
    /// signature is the signer's. A store re-reading its own log uses it to
    /// tell a broken log (corrupt) from objects a newer policy no longer
    /// accepts (ignored). `None`: this verifier has no policy to set apart.
    fn integrity_only(&self) -> Option<Box<dyn Verifier + Send + Sync>> {
        None
    }
}

/// Ed25519 only.
pub struct Ed25519;

impl Verifier for Ed25519 {
    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
        key.alg == Alg::Ed25519 && ed25519_verify(&key.key, message, signature)
    }
}

pub(crate) fn ed25519_verify(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, key).verify(message, signature).is_ok()
}

pub(crate) fn sha256(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

/// A signed object: `{ v: 1, kind, body, signer: [alg, key], sig }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    pub object: Object,
    pub signer: PublicKey,
    pub sig: Vec<u8>,
}

impl Signed {
    /// Sign `object` as `signer`; `sign` receives the exact signed bytes.
    pub fn sign(object: Object, signer: PublicKey, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> Signed {
        let sig = sign(&signing_bytes(&object, &signer));
        Signed { object, signer, sig }
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        signing_bytes(&self.object, &self.signer)
    }

    /// SHA-256 of the signed bytes. The signature is not covered, so a copy
    /// with a different valid signature is the same object; Revoke and
    /// Unfreeze name objects by this hash.
    pub fn hash(&self) -> Hash {
        #[cfg(feature = "hash-count")]
        hash_count::bump();
        sha256(&[&self.signing_bytes()])
    }

    /// The name of a batch item: the hash `object` would have signed on its
    /// own by the batch's `signer`. Revoke and Unfreeze name batch items by it.
    pub fn item_name(object: &Object, signer: &PublicKey) -> Hash {
        sha256(&[&signing_bytes(object, signer)])
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut m = envelope(&self.object, &self.signer);
        m.push(("sig".into(), Value::Bytes(self.sig.clone())));
        cbor::encode(&Value::Map(m))
    }

    /// Parse, refusing anything that is not exactly the canonical encoding of
    /// a version-1 object. Checks no signature.
    pub fn decode(raw: &[u8]) -> Result<Signed, Refusal> {
        let (kind, m) = envelope_of(raw)?;
        let get = |k: &str| m.iter().find(|(e, _)| e == k).map(|(_, x)| x).ok_or(Refusal::Malformed);
        let (body, signer, sig) = (get("body")?, get("signer")?, get("sig")?);
        let Value::Bytes(sig) = sig else { return Err(Refusal::Malformed) };
        let signer = PublicKey::from_value(signer)?;
        let object = Object::from_body(kind, body)?;
        Ok(Signed { object, signer, sig: sig.clone() })
    }

    /// The kind `raw` names in a well-formed envelope (the canonical
    /// encoding of a version-1 object of a known kind), its body not read:
    /// what a reader knows of an object whose body this build refuses.
    pub fn kind_of(raw: &[u8]) -> Option<Kind> {
        envelope_of(raw).ok().map(|(kind, _)| kind)
    }

    /// The first step of the verify path: the signature over the signed bytes.
    pub fn verify_signature(&self, v: &dyn Verifier) -> Result<(), Refusal> {
        v.verify(&self.signer, &self.signing_bytes(), &self.sig).then_some(()).ok_or(Refusal::Signature)
    }
}

/// The envelope checks of [`Signed::decode`], in its order, up to the body:
/// the kind and the five entries.
fn envelope_of(raw: &[u8]) -> Result<(Kind, Vec<(String, Value)>), Refusal> {
    if raw.len() > MAX_OBJECT {
        return Err(Refusal::Malformed);
    }
    let v = cbor::decode(raw)?;
    if cbor::encode(&v) != raw {
        return Err(Refusal::NonCanonical);
    }
    let Value::Map(m) = v else { return Err(Refusal::Malformed) };
    let get = |k: &str| m.iter().find(|(e, _)| e == k).map(|(_, x)| x).ok_or(Refusal::Malformed);
    let (ver, kind) = (get("v")?, get("kind")?);
    for k in ["body", "signer", "sig"] {
        get(k)?;
    }
    if m.len() != 5 {
        return Err(Refusal::Malformed);
    }
    if *ver != Value::Uint(VERSION) {
        return Err(Refusal::Version);
    }
    let kind = match kind {
        Value::Text(k) => Kind::parse(k).ok_or(Refusal::Malformed)?,
        _ => return Err(Refusal::Malformed),
    };
    Ok((kind, m))
}

fn envelope(object: &Object, signer: &PublicKey) -> Vec<(String, Value)> {
    vec![
        ("v".into(), Value::Uint(VERSION)),
        ("kind".into(), Value::Text(object.kind().name().into())),
        ("body".into(), object.body()),
        ("signer".into(), signer.value()),
    ]
}

fn signing_bytes(object: &Object, signer: &PublicKey) -> Vec<u8> {
    let mut out = OBJECT_DOMAIN.to_vec();
    out.extend(cbor::encode(&Value::Map(envelope(object, signer))));
    out
}

/// Per-thread count of [`Signed::hash`] calls, for the simulator (its runtime
/// runs on the calling thread). Compiled only with the `hash-count` feature.
#[cfg(feature = "hash-count")]
pub mod hash_count {
    use std::cell::Cell;

    thread_local! {
        static HASHES: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn bump() {
        HASHES.with(|n| n.set(n.get() + 1));
    }

    /// The calls so far on this thread.
    pub fn get() -> u64 {
        HASHES.with(Cell::get)
    }
}
