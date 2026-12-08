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
    /// The held head is on the well-linked prefix, but entries above it are
    /// missing or out of order. Nothing was rewritten: the view is incomplete,
    /// and the held head must not advance past the gap.
    Incomplete,
    /// The chain breaks, forks, or no longer holds the held head, at or before
    /// `seq`.
    Rewritten { seq: u64 },
}

/// The head of a chain, if it has one.
pub fn head(chain: &[Link]) -> Option<Head> {
    chain.last().map(|l| Head { len: chain.len() as u64, hash: l.hash })
}

/// The head of `chain`'s longest well-linked prefix: entries in sequence
/// order, each naming its predecessor's hash. Never crosses a gap or a fork,
/// so it is the furthest head a receiver may hold from this view. A chain that
/// starts at 0 must name genesis; a compacted prefix starts wherever it starts.
pub fn prefix_head(chain: &[Link]) -> Option<Head> {
    let first = chain.first()?;
    if first.seq == 0 && first.prev != ZERO {
        return None;
    }
    let mut tip = Head { len: first.seq + 1, hash: first.hash };
    for l in &chain[1..] {
        if l.seq != tip.len || l.prev != tip.hash {
            break;
        }
        tip = Head { len: l.seq + 1, hash: l.hash };
    }
    Some(tip)
}

/// Check `chain` (entries in sequence order, as [`crate::Store::history`]
/// returns them) against a head held from an earlier exchange.
///
/// Only the contiguous prefix is judged. A restart re-gossips a device's
/// history, so a newer entry can arrive before its predecessor: a gap (a
/// sequence jump, or an entry that does not name the previous present one)
/// above the held head is an incomplete view, not a rewrite. A gap at or below
/// the held head, a fork, or a hash mismatch at the held head is still a
/// rewrite.
pub fn check(held: &Head, chain: &[Link]) -> ChainCheck {
    let mut prev = ZERO;
    let mut prefix = 0usize;
    let mut brk: Option<(usize, u64)> = None;
    for (i, l) in chain.iter().enumerate() {
        if l.seq != i as u64 || l.prev != prev {
            brk = Some((i, l.seq));
            break;
        }
        prev = l.hash;
        prefix = i + 1;
    }
    // The held head's hash is checked whenever the prefix reaches it, gap or
    // not: an incomplete view above it never excuses a mismatch at it.
    if held.len > 0
        && held.len as usize <= prefix
        && chain[held.len as usize - 1].hash != held.hash
    {
        return ChainCheck::Rewritten { seq: held.len - 1 };
    }
    match brk {
        // A lower sequence number is a fork; a gap below the held head lost it.
        Some((i, seq)) if seq < i as u64 || held.len > i as u64 => {
            ChainCheck::Rewritten { seq: i as u64 }
        }
        Some(_) => ChainCheck::Incomplete,
        None if held.len as usize > prefix => ChainCheck::Truncated,
        None => ChainCheck::Extends,
    }
}
