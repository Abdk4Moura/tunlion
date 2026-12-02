//! The pending-changes batch (design section 4, CONTRACT.md A11).
//!
//! Devices queue changes; one owner-proof confirmation signs them together.
//! The confirming screen decodes the exact bytes it will sign, renders every
//! item with the device that queued it, and computes the challenge from those
//! bytes itself ([`Batch::challenge`]). A batch counts whole or not at all, and
//! never carries a credential change: those are refused here, at encode and at
//! decode.
//!
//! Wire format v1, all integers big-endian:
//!
//! ```text
//! "tunlion/batch/v1\0"
//! u8  mesh length   | mesh (the owner fingerprint, UTF-8)
//! u16 item count
//! per item:
//!   u8  kind
//!   u8  queued_by length | queued_by (the queuing device, UTF-8)
//!   u32 body length      | body (the item's canonical object bytes)
//! ```
//!
//! Items keep their queue order. The body is opaque here: it is the object's
//! canonical encoding, which `tunlion-objects` defines.

use crate::Error;

// PROTOCOL LITERAL: frozen. The batch magic is inside every signed challenge.
const MAGIC: &[u8] = b"tunlion/batch/v1\0";

pub const MAX_ITEMS: usize = 256;
pub const MAX_BODY: usize = 64 * 1024;

/// What an item is. Codes are part of the signed bytes and never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Kind {
    /// Recognised only to be refused: credential changes are never batched.
    CredentialAdd = 1,
    /// Recognised only to be refused.
    CredentialRemove = 2,
    Mesh = 3,
    Enrol = 4,
    Remove = 5,
    Freeze = 6,
    Unfreeze = 7,
    GroupTag = 8,
    Link = 9,
    AuthKey = 10,
    KeyRevoke = 11,
    Pair = 12,
    Publish = 13,
    Grant = 14,
    Revoke = 15,
    Never = 16,
    Exception = 17,
    Answer = 18,
}

impl Kind {
    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(c: u8) -> Option<Kind> {
        use Kind::*;
        [
            CredentialAdd, CredentialRemove, Mesh, Enrol, Remove, Freeze, Unfreeze, GroupTag, Link,
            AuthKey, KeyRevoke, Pair, Publish, Grant, Revoke, Never, Exception, Answer,
        ]
        .into_iter()
        .find(|k| k.code() == c)
    }

    pub fn is_credential_change(self) -> bool {
        matches!(self, Kind::CredentialAdd | Kind::CredentialRemove)
    }
}

/// One queued change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub kind: Kind,
    /// The device that queued it, shown next to the item.
    pub queued_by: String,
    /// The object's canonical bytes.
    pub body: Vec<u8>,
}

/// A validated batch: at least one item, no credential change, no item twice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    mesh: String,
    items: Vec<Item>,
}

impl Batch {
    pub fn new(mesh: &str, items: Vec<Item>) -> Result<Batch, Error> {
        if mesh.is_empty() || mesh.len() > u8::MAX as usize {
            return Err(Error::Malformed("batch mesh"));
        }
        if items.is_empty() {
            return Err(Error::BatchEmpty);
        }
        if items.len() > MAX_ITEMS {
            return Err(Error::BatchTooLarge);
        }
        for (i, it) in items.iter().enumerate() {
            if it.kind.is_credential_change() {
                return Err(Error::BatchCredential);
            }
            if it.queued_by.is_empty() || it.queued_by.len() > u8::MAX as usize {
                return Err(Error::Malformed("batch item device"));
            }
            if it.body.is_empty() {
                return Err(Error::Malformed("batch item body"));
            }
            if it.body.len() > MAX_BODY {
                return Err(Error::BatchTooLarge);
            }
            // The same change twice would render twice and mean once.
            if items[..i].iter().any(|o| o.kind == it.kind && o.body == it.body) {
                return Err(Error::BatchDuplicate);
            }
        }
        Ok(Batch { mesh: mesh.to_string(), items })
    }

    /// The owner fingerprint of the mesh the batch is for.
    pub fn mesh(&self) -> &str {
        &self.mesh
    }

    pub fn items(&self) -> &[Item] {
        &self.items
    }

    /// The exact bytes the confirmation signs.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.push(self.mesh.len() as u8);
        out.extend_from_slice(self.mesh.as_bytes());
        out.extend_from_slice(&(self.items.len() as u16).to_be_bytes());
        for it in &self.items {
            out.push(it.kind.code());
            out.push(it.queued_by.len() as u8);
            out.extend_from_slice(it.queued_by.as_bytes());
            out.extend_from_slice(&(it.body.len() as u32).to_be_bytes());
            out.extend_from_slice(&it.body);
        }
        out
    }

    /// Parse and validate. Every accepted input re-encodes to itself.
    pub fn decode(bytes: &[u8]) -> Result<Batch, Error> {
        let mut r = bytes.strip_prefix(MAGIC).ok_or(Error::Malformed("batch magic"))?;
        let mesh = string(take_len8(&mut r)?)?;
        let count = u16::from_be_bytes(take(&mut r, 2)?.try_into().expect("2 bytes")) as usize;
        if count > MAX_ITEMS {
            return Err(Error::BatchTooLarge);
        }
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            let code = take(&mut r, 1)?[0];
            let kind = Kind::from_code(code).ok_or(Error::Malformed("batch item kind"))?;
            let queued_by = string(take_len8(&mut r)?)?;
            let n = u32::from_be_bytes(take(&mut r, 4)?.try_into().expect("4 bytes")) as usize;
            if n > MAX_BODY {
                return Err(Error::BatchTooLarge);
            }
            items.push(Item { kind, queued_by, body: take(&mut r, n)?.to_vec() });
        }
        if !r.is_empty() {
            return Err(Error::Malformed("batch trailing bytes"));
        }
        Batch::new(&mesh, items)
    }

    /// The challenge owner proof signs: [`crate::challenge`] of
    /// [`Batch::encode`].
    pub fn challenge(&self) -> [u8; 32] {
        crate::challenge(&self.encode())
    }

    /// Whether any item was queued by a device other than `confirming_device`.
    /// Then the confirming screen's default button is Review.
    pub fn needs_review(&self, confirming_device: &str) -> bool {
        self.items.iter().any(|it| it.queued_by != confirming_device)
    }
}

fn take<'a>(r: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
    if r.len() < n {
        return Err(Error::Malformed("batch length"));
    }
    let (a, b) = r.split_at(n);
    *r = b;
    Ok(a)
}

fn take_len8<'a>(r: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let n = take(r, 1)?[0] as usize;
    take(r, n)
}

fn string(b: &[u8]) -> Result<String, Error> {
    String::from_utf8(b.to_vec()).map_err(|_| Error::Malformed("batch UTF-8"))
}
