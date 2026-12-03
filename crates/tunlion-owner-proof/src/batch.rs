//! The pending-changes queue and the batch it becomes (design section 4,
//! CONTRACT.md A11).
//!
//! Devices queue changes as `tunlion_objects::BatchItem`s (the change and the
//! device that queued it); one owner-proof confirmation signs them together as
//! one `Object::Batch`. There is one object format: the batch is that object,
//! its items are `[kind, queued_by, body]`, and the bytes owner proof signs are
//! its `Signed::signing_bytes`. So the queuing device of every item is signed,
//! and a passkey's challenge is [`crate::challenge`] of exactly those bytes:
//! the confirming device decodes the object it is shown, renders each item
//! with its queuer, and computes the challenge itself.
//!
//! [`batch`] refuses what the object decoder refuses (credential changes,
//! genesis, nested batches, device-layer kinds, an empty list) before
//! anything is signed, plus the same change queued twice.

use tunlion_objects::{BatchItem, DeviceKey, Kind, Object, SignedBy};

use crate::Error;

/// Whether `kind` may be an item of a batch.
pub fn batchable(kind: Kind) -> Result<(), Error> {
    match kind {
        Kind::Genesis | Kind::CredAdd | Kind::CredRm => Err(Error::BatchCredential),
        Kind::Batch => Err(Error::Malformed("nested batch")),
        k if matches!(k.signed_by(), SignedBy::Owner | SignedBy::Either) => Ok(()),
        _ => Err(Error::Malformed("not an owner-proof kind")),
    }
}

/// The batch object for the queue `pending`, in queue order.
pub fn batch(pending: &[BatchItem]) -> Result<Object, Error> {
    if pending.is_empty() {
        return Err(Error::BatchEmpty);
    }
    for (i, p) in pending.iter().enumerate() {
        batchable(p.object.kind())?;
        // The same change twice would render twice and mean once, whoever
        // queued it.
        if pending[..i].iter().any(|q| q.object == p.object) {
            return Err(Error::BatchDuplicate);
        }
    }
    Ok(Object::Batch { items: pending.to_vec() })
}

/// Whether any item of a batch was queued by a device other than
/// `confirming_device`. Then the confirming screen's default button is Review.
/// `items` are the decoded, signed items, so this reads only signed facts.
pub fn needs_review(items: &[BatchItem], confirming_device: &DeviceKey) -> bool {
    items.iter().any(|p| &p.queued_by != confirming_device)
}
