//! The pending-changes queue and the batch it becomes (design section 4,
//! CONTRACT.md A11).
//!
//! Devices queue changes; one owner-proof confirmation signs them together as
//! one `tunlion_objects::Object::Batch`. There is one object format: the batch
//! is that object, and the bytes owner proof signs are its
//! `Signed::signing_bytes`. A passkey's challenge is [`crate::challenge`] of
//! exactly those bytes, so the confirming device decodes the object it is
//! shown, renders it, and computes the challenge itself.
//!
//! [`batch`] refuses what the object decoder refuses (credential changes,
//! genesis, nested batches, device-layer kinds, an empty list) before
//! anything is signed, plus the same change queued twice.
//!
//! The queuing device ([`Pending::queued_by`]) is NOT in the signed bytes yet:
//! `Object::Batch` items are `[kind, body]`. Until the object format carries
//! it, it is the queue's local record and must not be trusted across devices.

use tunlion_objects::{DeviceKey, Kind, Object, SignedBy};

use crate::Error;

/// One queued change and the device that queued it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub queued_by: DeviceKey,
    pub object: Object,
}

/// Whether `kind` may be an item of a batch.
pub fn batchable(kind: Kind) -> Result<(), Error> {
    match kind {
        Kind::Genesis | Kind::CredAdd | Kind::CredRm => Err(Error::BatchCredential),
        Kind::Batch => Err(Error::Malformed("nested batch")),
        k if matches!(k.signed_by(), SignedBy::Owner | SignedBy::Either) => Ok(()),
        _ => Err(Error::Malformed("not an owner-proof kind")),
    }
}

/// The batch object for `pending`, in queue order.
pub fn batch(pending: &[Pending]) -> Result<Object, Error> {
    if pending.is_empty() {
        return Err(Error::BatchEmpty);
    }
    for (i, p) in pending.iter().enumerate() {
        batchable(p.object.kind())?;
        // The same change twice would render twice and mean once.
        if pending[..i].iter().any(|q| q.object == p.object) {
            return Err(Error::BatchDuplicate);
        }
    }
    Ok(Object::Batch { items: pending.iter().map(|p| p.object.clone()).collect() })
}

/// Whether any item was queued by a device other than `confirming_device`.
/// Then the confirming screen's default button is Review.
pub fn needs_review(pending: &[Pending], confirming_device: &DeviceKey) -> bool {
    pending.iter().any(|p| &p.queued_by != confirming_device)
}
