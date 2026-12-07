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
    /// A sequence number is missing from the history we hold (a partial
    /// delivery, entries still in flight). Nothing is accused and the head does
    /// not advance until the gap arrives.
    Incomplete { seq: u64 },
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
        if l.seq != i as u64 {
            // A sequence that repeats or goes backwards is a contradiction; a
            // sequence that jumps ahead is a gap, which is not evidence.
            return if i > 0 && l.seq <= chain[i - 1].seq {
                ChainCheck::Rewritten { seq: i as u64 }
            } else {
                ChainCheck::Incomplete { seq: i as u64 }
            };
        }
        if l.prev != prev {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A contiguous chain of `n` links, hash of link `i` derived from `seed`.
    fn chain(n: u64, seed: u8) -> Vec<Link> {
        let mut out: Vec<Link> = Vec::new();
        let mut prev = ZERO;
        for seq in 0..n {
            let mut hash = [0u8; 32];
            hash[0] = seed;
            hash[1] = seq as u8;
            out.push(Link { seq, hash, prev });
            prev = hash;
        }
        out
    }

    /// Drop the links whose seq is in `missing`.
    fn without(links: &[Link], missing: &[u64]) -> Vec<Link> {
        links.iter().copied().filter(|l| !missing.contains(&l.seq)).collect()
    }

    #[test]
    fn a_missing_sequence_is_a_gap_not_a_rewrite() {
        let full = chain(23, 7);
        let clean_head = Head { len: 20, hash: full[19].hash };
        // 22 arrived before 20 and 21: the held history reads 0..19, 22.
        let partial = without(&full, &[20, 21]);
        assert_eq!(check(&clean_head, &partial), ChainCheck::Incomplete { seq: 20 });
        // 20 arrives; 21 is still in flight.
        let partial = without(&full, &[21]);
        assert_eq!(check(&clean_head, &partial), ChainCheck::Incomplete { seq: 21 });
        // Everything arrives: the prefix still matches, so it extends.
        assert_eq!(check(&clean_head, &full), ChainCheck::Extends);
        // A gap with nothing held is still only a gap.
        assert_eq!(check(&Head { len: 0, hash: ZERO }, &partial), ChainCheck::Incomplete { seq: 21 });
    }

    #[test]
    fn a_duplicate_or_contradicting_link_is_still_a_rewrite() {
        let full = chain(4, 9);
        // A second link claiming seq 1: a fork, not a gap.
        let mut dup = full.clone();
        dup.insert(2, Link { seq: 1, hash: [0xEE; 32], prev: full[0].hash });
        assert_eq!(check(&Head { len: 0, hash: ZERO }, &dup), ChainCheck::Rewritten { seq: 2 });
        // A wrong prev inside a contiguous run.
        let mut broken = full.clone();
        broken[2].prev = [0x77; 32];
        assert_eq!(check(&Head { len: 0, hash: ZERO }, &broken), ChainCheck::Rewritten { seq: 2 });
        // A different hash at the held head.
        let other = chain(4, 10);
        assert_eq!(check(&Head { len: 3, hash: full[2].hash }, &other), ChainCheck::Rewritten { seq: 2 });
    }
}
