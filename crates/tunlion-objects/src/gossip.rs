//! Anti-entropy (design section 6): each device keeps a fingerprint of what it
//! holds and compares it with a neighbour's, exchanging only the differences.
//! Everything is O(n) over the sorted hash list the store keeps.
//!
//! The fingerprint is a hash of the sorted list, not an XOR of its members: a
//! signer can mint objects at will, and XOR fingerprints can be matched by
//! solving a linear system over its own objects, hiding a difference.

use crate::object::Hash;
use crate::signed::sha256;

pub const SET_FP_DOMAIN: &[u8] = b"tunlion/set-fp/v1\0";
/// Buckets by the first four bits of the hash.
pub const BUCKETS: usize = 16;

/// SHA-256 over the domain, the count (u64, big-endian) and the hashes in
/// ascending order.
pub fn fingerprint(sorted: &[Hash]) -> Hash {
    debug_assert!(sorted.windows(2).all(|w| w[0] < w[1]), "hashes must be sorted and distinct");
    let count = (sorted.len() as u64).to_be_bytes();
    let mut parts: Vec<&[u8]> = vec![SET_FP_DOMAIN, &count];
    parts.extend(sorted.iter().map(|h| h.as_slice()));
    sha256(&parts)
}

/// The fingerprint of each bucket, so two devices narrow a difference to the
/// buckets that differ before listing hashes.
pub fn buckets(sorted: &[Hash]) -> [Hash; BUCKETS] {
    std::array::from_fn(|b| {
        let start = sorted.partition_point(|h| ((h[0] >> 4) as usize) < b);
        let end = sorted.partition_point(|h| ((h[0] >> 4) as usize) <= b);
        fingerprint(&sorted[start..end])
    })
}

/// The buckets whose fingerprints differ.
pub fn differing(mine: &[Hash; BUCKETS], theirs: &[Hash; BUCKETS]) -> Vec<usize> {
    (0..BUCKETS).filter(|b| mine[*b] != theirs[*b]).collect()
}

/// The hashes in `theirs` that `mine` lacks; both sorted. One merge pass.
pub fn missing(mine: &[Hash], theirs: &[Hash]) -> Vec<Hash> {
    let (mut i, mut out) = (0, Vec::new());
    for h in theirs {
        while i < mine.len() && mine[i] < *h {
            i += 1;
        }
        if mine.get(i) != Some(h) {
            out.push(*h);
        }
    }
    out
}
