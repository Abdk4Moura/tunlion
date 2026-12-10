//! "Ask my phone": the fixed numbers of an owner ask and the number the
//! person matches (`proofs/access_model.py` ASK-*).
//!
//! One of the owner's devices that needs owner proof signs an `OwnerAsk`
//! carrying the exact object it will publish; the owner's phone shows a card
//! built from that object and its own store, the person picks the number the
//! asker shows and touches the fingerprint sensor, and the phone's chip key
//! signs. The routing, the state and the card live with the bridge; this
//! module holds what both sides must compute identically from the ask alone.
//!
//! The number is a function of the ask's hash only, so the asker and the
//! phone derive it without exchanging it, and a different ask (a replaced or
//! forged one) shows a different number with probability 89/90.

use crate::Time;

/// How long an ask lives, from each side's own receipt (owner decision D3).
pub const ASK_TTL: Time = 10 * 60;

/// Per asker, at most this many asks are shown in [`FLOOD_WINDOW`]; beyond
/// that they collapse into one row (ASK-FLOOD).
pub const MAX_SHOWN_PER_WINDOW: usize = 5;

/// The window [`MAX_SHOWN_PER_WINDOW`] counts over.
pub const FLOOD_WINDOW: Time = 10 * 60;

/// At most this many asks are open on one phone, from all askers together.
pub const MAX_OPEN_PER_PHONE: usize = 20;

/// The lowest and highest number shown: always two digits.
const LOW: u8 = 10;
const SPAN: u16 = 90;

fn two_digits(a: u8, b: u8) -> u8 {
    LOW + (u16::from_be_bytes([a, b]) % SPAN) as u8
}

/// The two-digit number the asker shows for the ask named `hash`.
pub fn number(hash: &[u8; 32]) -> u8 {
    two_digits(hash[0], hash[1])
}

/// The three numbers the phone offers for the ask named `hash`: the asker's
/// [`number`] and two others, all distinct, in an order that is also a
/// function of the hash (so the right one is not always first).
pub fn choices(hash: &[u8; 32]) -> [u8; 3] {
    let right = number(hash);
    let mut others = Vec::with_capacity(2);
    for pair in hash[2..30].chunks(2) {
        let n = two_digits(pair[0], pair[1]);
        if n != right && !others.contains(&n) {
            others.push(n);
            if others.len() == 2 {
                break;
            }
        }
    }
    // 14 pairs of a hash all landing on at most two values is not a hash; it
    // still yields distinct numbers.
    let mut k = right;
    while others.len() < 2 {
        k = LOW + (k - LOW + 1) % SPAN as u8;
        if k != right && !others.contains(&k) {
            others.push(k);
        }
    }
    let mut out = [others[0], others[1], others[1]];
    let at = (hash[31] % 3) as usize;
    out[at] = right;
    let mut rest = others.into_iter();
    for (i, slot) in out.iter_mut().enumerate() {
        if i != at {
            *slot = rest.next().expect("two others");
        }
    }
    out
}

/// Whether `picked` is the asker's number. A wrong pick declines the ask.
pub fn matches(hash: &[u8; 32], picked: u8) -> bool {
    picked == number(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(seed: u8) -> [u8; 32] {
        let mut x = [0u8; 32];
        let mut s = (seed as u32).wrapping_mul(2654435761).wrapping_add(1);
        for b in &mut x {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            *b = s as u8;
        }
        x
    }

    #[test]
    fn the_number_has_two_digits() {
        for seed in 0..=255 {
            let n = number(&h(seed));
            assert!((10..=99).contains(&n), "{n}");
        }
        assert_eq!(number(&[0; 32]), 10);
        assert_eq!(number(&[0xff; 32]), 10 + (0xffff % 90) as u8);
    }

    #[test]
    fn the_choices_hold_the_number_once_and_are_distinct() {
        let mut places = [0usize; 3];
        for seed in 0..=255 {
            let x = h(seed);
            let c = choices(&x);
            assert_eq!(c.iter().filter(|n| **n == number(&x)).count(), 1, "{c:?}");
            assert!(c[0] != c[1] && c[1] != c[2] && c[0] != c[2], "{c:?}");
            assert!(c.iter().all(|n| (10..=99).contains(n)), "{c:?}");
            places[c.iter().position(|n| *n == number(&x)).unwrap()] += 1;
            assert!(matches(&x, number(&x)));
            assert!(c.iter().filter(|n| matches(&x, **n)).count() == 1);
        }
        assert!(places.iter().all(|p| *p > 0), "the right number sits in every place: {places:?}");
    }

    #[test]
    fn a_degenerate_hash_still_gives_three_numbers() {
        for b in [0u8, 0x5a, 0xff] {
            let c = choices(&[b; 32]);
            assert!(c[0] != c[1] && c[1] != c[2] && c[0] != c[2], "{c:?}");
            assert!(c.contains(&number(&[b; 32])));
        }
    }

    #[test]
    fn the_lifetimes_are_the_owners() {
        assert_eq!(ASK_TTL, 600);
        assert_eq!((MAX_SHOWN_PER_WINDOW, FLOOD_WINDOW, MAX_OPEN_PER_PHONE), (5, 600, 20));
    }
}
