//! The per-device history hash chain (design section 6). Each `history` entry
//! a device signs names the previous entry's hash, so an entry's hash commits
//! to everything before it. Peers keep the latest head (length and hash) they
//! saw; a head that is no longer on the device's chain is a rewrite or a
//! truncation, caught by the receiver, never reported by the device itself.

use crate::object::Hash;

/// The `prev` of the first entry.
pub const ZERO: Hash = [0; 32];

/// A chain's head: its length and the hash of its last entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub len: u64,
    pub hash: Hash,
}

/// One entry as the chain sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    pub seq: u64,
    pub hash: Hash,
    pub prev: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainCheck {
    /// The chain is well linked and the held head is on it.
    Extends,
    /// The chain is well linked but shorter than the held head.
    Truncated,
    /// The chain breaks, forks, or no longer holds the held head, at or before
    /// `seq`.
    Rewritten { seq: u64 },
}

/// The head of a chain, if it has one.
pub fn head(chain: &[Link]) -> Option<Head> {
    chain.last().map(|l| Head { len: chain.len() as u64, hash: l.hash })
}

/// Check `chain` (entries in sequence order, as [`crate::Store::history`]
/// returns them) against a head held from an earlier exchange.
pub fn check(held: &Head, chain: &[Link]) -> ChainCheck {
    let mut prev = ZERO;
    for (i, l) in chain.iter().enumerate() {
        if l.seq != i as u64 || l.prev != prev {
            return ChainCheck::Rewritten { seq: i as u64 };
        }
        prev = l.hash;
    }
    if held.len == 0 {
        return ChainCheck::Extends;
    }
    match chain.get(held.len as usize - 1) {
        None => ChainCheck::Truncated,
        Some(l) if l.hash != held.hash => ChainCheck::Rewritten { seq: held.len - 1 },
        Some(_) => ChainCheck::Extends,
    }
}
