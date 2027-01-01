//! Which key holds a v4 overlay address: ONE decision ([`decide`]).
//!
//! The v4 overlay address is 17 bits of a key hash, so two keys can derive
//! the same one. The v6 address carries 80 bits of the key hash and stays
//! the identity; v4 is a convenience alias that exactly one key may hold
//! here at a time.
//!
//! The holder of an address is, among the keys that derive it and are
//! admitted here now (an owner device, a mesh member, or a device this
//! device's own live pair introduces; a key whose admission ended or that the
//! owner cut claims nothing, and is dropped from the [`Ledger`]):
//!
//! 1. this device, for its own address;
//! 2. else a device the owner enrolled (signed `Enrol`, or an owned key's
//!    redemption) over any other. Every device reads the same signed store,
//!    so every device agrees on this step;
//! 3. else, within the same rank, the key this device verified first
//!    ([`Ledger`], persisted, so a restart keeps the holder). A later key
//!    never replaces it;
//! 4. two owner devices that this device has never verified: the lower key
//!    (the owner's own devices collide only by chance, and the store alone
//!    then decides, the same everywhere). Two other keys that were never
//!    verified here: nobody, until one is.
//!
//! The route table aliases a v4 address to its holder's v6 route, the gate
//! accepts a v4 source only from its holder, and the names answer an `A`
//! record only for an address exactly one key claims. Everything else sees
//! only the v6 address.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

/// The most keys whose first verification is remembered.
const LEDGER_MAX: usize = 4096;

/// How a claimant ranks, highest last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rank {
    /// Not an owner device: a paired device, or one a join key admitted.
    Outside,
    /// A device the owner enrolled.
    Enrolled,
    /// This device.
    This,
}

/// One key that derives a v4 address. `first` is where this device first
/// verified it ([`Ledger`]); `None` when it never has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claim {
    pub key: [u8; 32],
    pub rank: Rank,
    pub first: Option<u64>,
}

/// Who holds each claimed v4 address, and the addresses more than one key
/// claims. What every consumer of a v4 overlay address reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Held {
    by: BTreeMap<Ipv4Addr, [u8; 32]>,
    /// Addresses two or more keys claim, with every claimant.
    shared: BTreeMap<Ipv4Addr, BTreeSet<[u8; 32]>>,
}

impl Held {
    /// May `key` use `addr`: route to it, or send from it?
    pub fn holds(&self, addr: Ipv4Addr, key: &[u8; 32]) -> bool {
        self.by.get(&addr) == Some(key)
    }

    /// May a link proven as `key` (`None`: no key proven) send from `addr`?
    /// Not when another key holds it or shares it: only its holder may. An
    /// address no key known here claims is nobody's to defend.
    pub fn may_send_from(&self, addr: Ipv4Addr, key: Option<&[u8; 32]>) -> bool {
        let claimed = self.by.contains_key(&addr) || self.shared.contains_key(&addr);
        !claimed || key.is_some_and(|k| self.holds(addr, k))
    }

    /// May a name whose v6 is `v6` answer `A` with `addr`? Only when the
    /// device with that v6 holds it and no other key claims it: a shared
    /// address is never handed out by name, whoever holds it.
    pub fn answers_a(&self, addr: Ipv4Addr, v6: Ipv6Addr) -> bool {
        !self.shared.contains_key(&addr)
            && self.by.get(&addr).is_some_and(|k| filament_overlay::addr_from_pubkey(k) == v6)
    }

    /// The v4 address `key` holds, if it holds the one it derives: what a
    /// command shows for a device (`tunlion addr`).
    pub fn held_by(&self, key: &[u8; 32]) -> Option<Ipv4Addr> {
        let a = filament_overlay::addr_v4_from_pubkey(key);
        self.holds(a, key).then_some(a)
    }

    /// Each held address and its holder's v6: what the route table aliases.
    pub fn route_alias(&self) -> HashMap<Ipv4Addr, Ipv6Addr> {
        self.by.iter().map(|(a, k)| (*a, filament_overlay::addr_from_pubkey(k))).collect()
    }

    /// Each key that derives an address another key holds (or that nobody
    /// holds), with the address and its holder.
    pub fn withheld(&self) -> Vec<(Ipv4Addr, [u8; 32], Option<[u8; 32]>)> {
        let mut out = Vec::new();
        for (addr, keys) in &self.shared {
            let holder = self.by.get(addr).copied();
            for k in keys {
                if Some(*k) != holder {
                    out.push((*addr, *k, holder));
                }
            }
        }
        out
    }
}

/// The holder of one address among its claimants. Pure.
fn holder(claims: &[Claim]) -> Option<[u8; 32]> {
    let top = claims.iter().map(|c| c.rank).max()?;
    let mut best: Vec<&Claim> = claims.iter().filter(|c| c.rank == top).collect();
    best.sort_by_key(|c| (c.first.is_none(), c.first, c.key));
    best.dedup_by_key(|c| c.key);
    match best.as_slice() {
        [only] => Some(only.key),
        [a, b, ..] if a.first.is_some() && a.first != b.first => Some(a.key),
        [a, ..] if a.first.is_none() && top >= Rank::Enrolled => Some(a.key),
        _ => None,
    }
}

/// THE decision: who holds each v4 address among `claims` (address, claim).
/// Pure; the only caller of [`holder`].
pub fn decide(claims: &[(Ipv4Addr, Claim)]) -> Held {
    let mut by_addr: BTreeMap<Ipv4Addr, Vec<Claim>> = BTreeMap::new();
    for (a, c) in claims {
        by_addr.entry(*a).or_default().push(*c);
    }
    let mut held = Held::default();
    for (a, cs) in by_addr {
        let keys: BTreeSet<[u8; 32]> = cs.iter().map(|c| c.key).collect();
        if let Some(k) = holder(&cs) {
            held.by.insert(a, k);
        }
        if keys.len() > 1 {
            held.shared.insert(a, keys);
        }
    }
    held
}

/// The order in which this device first verified each key, persisted so a
/// restart (where keys come back from the store all at once, in no order)
/// keeps the holder of a shared address.
#[derive(Debug, Default)]
pub struct Ledger {
    first: BTreeMap<[u8; 32], u64>,
    path: Option<PathBuf>,
}

impl Ledger {
    /// Read the ledger at `path` (none: memory only). File IO: call it off
    /// the runtime workers.
    pub fn load_blocking(path: Option<PathBuf>) -> Ledger {
        let first = path
            .as_deref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<BTreeMap<String, u64>>(&b).ok())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(k, n)| Some((hex::decode(k).ok()?.try_into().ok()?, n)))
            .collect();
        Ledger { first, path }
    }

    /// `key` was verified on a link: remember when, the first time. True
    /// when it is new. Writes the file: call it off the runtime workers.
    pub fn saw_blocking(&mut self, key: &[u8; 32]) -> bool {
        if self.first.contains_key(key) || self.first.len() >= LEDGER_MAX {
            return false;
        }
        let next = self.first.values().max().map_or(0, |n| n + 1);
        self.first.insert(*key, next);
        self.save_blocking();
        true
    }

    /// Forget `keys` (their admission here ended, or the owner cut them): a
    /// key that comes back is a new arrival. True when any was held. Writes
    /// the file: call it off the runtime workers.
    pub fn forget_blocking(&mut self, keys: &[[u8; 32]]) -> bool {
        let before = self.first.len();
        self.first.retain(|k, _| !keys.contains(k));
        let changed = self.first.len() != before;
        if changed {
            self.save_blocking();
        }
        changed
    }

    /// Write the ledger whole or not at all: a temporary file beside it,
    /// then a rename over it, so a crash mid-write leaves the old ledger.
    fn save_blocking(&self) {
        let Some(p) = &self.path else { return };
        let v: BTreeMap<String, u64> = self.first.iter().map(|(k, n)| (hex::encode(k), *n)).collect();
        let Ok(bytes) = serde_json::to_vec(&v) else { return };
        let tmp = p.with_extension("json.tmp");
        if super::names_svc::write_owner_only(&tmp, &bytes).is_ok() && std::fs::rename(&tmp, p).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    pub fn first(&self, key: &[u8; 32]) -> Option<u64> {
        self.first.get(key).copied()
    }

    pub fn keys(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.first.keys()
    }
}

/// The claims to decide over: this device, every key verified here, and
/// every owner device the store lists, each ranked by `standing` (`None`:
/// not admitted here now, so it claims nothing). Pure.
pub fn claims(
    me: Option<[u8; 32]>,
    ledger: &Ledger,
    enrolled: &[[u8; 32]],
    standing: &dyn Fn(&[[u8; 32]]) -> Vec<Option<Rank>>,
) -> Vec<(Ipv4Addr, Claim)> {
    let mut keys: BTreeSet<[u8; 32]> = ledger.keys().copied().collect();
    keys.extend(enrolled.iter().copied());
    if let Some(m) = me {
        keys.remove(&m);
    }
    let keys: Vec<[u8; 32]> = keys.into_iter().collect();
    let ranks = standing(&keys);
    let mut out: Vec<(Ipv4Addr, Claim)> = keys
        .iter()
        .zip(ranks)
        .filter_map(|(k, r)| Some((filament_overlay::addr_v4_from_pubkey(k), Claim { key: *k, rank: r?, first: ledger.first(k) })))
        .collect();
    if let Some(m) = me {
        out.push((filament_overlay::addr_v4_from_pubkey(&m), Claim { key: m, rank: Rank::This, first: None }));
    }
    out
}

/// A claimant's rank from its admission here: none claims nothing.
pub fn rank_of(a: Option<crate::access_store::Admission>) -> Option<Rank> {
    use crate::access_store::Admission;
    a.map(|a| if a == Admission::Owner { Rank::Enrolled } else { Rank::Outside })
}

/// The ledger's keys that claim nothing now (their admission here ended, or
/// the owner cut them): what the daemon forgets. Pure.
pub fn unclaimed(ledger: &Ledger, claims: &[(Ipv4Addr, Claim)]) -> Vec<[u8; 32]> {
    ledger.keys().filter(|k| !claims.iter().any(|(_, c)| c.key == **k)).copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 7);

    fn c(k: u8, rank: Rank, first: Option<u64>) -> (Ipv4Addr, Claim) {
        (A, Claim { key: [k; 32], rank, first })
    }

    #[test]
    fn only_the_holder_may_send_from_a_claimed_address() {
        let h = decide(&[c(1, Rank::Outside, Some(0)), c(2, Rank::Outside, Some(1))]);
        assert!(h.may_send_from(A, Some(&[1; 32])));
        assert!(!h.may_send_from(A, Some(&[2; 32])), "the later key cannot send as the holder");
        assert!(!h.may_send_from(A, None), "nor can a link with no proven key");
        assert!(h.may_send_from(Ipv4Addr::new(198, 18, 0, 9), None), "an unclaimed address");
        let h = decide(&[c(1, Rank::Outside, None), c(2, Rank::Outside, None)]);
        assert!(!h.may_send_from(A, Some(&[1; 32])) && !h.may_send_from(A, Some(&[2; 32])), "held by nobody");
    }

    #[test]
    fn a_lone_claimant_holds_its_address_and_answers_a() {
        let h = decide(&[c(1, Rank::Outside, None)]);
        assert!(h.holds(A, &[1; 32]));
        assert!(h.answers_a(A, filament_overlay::addr_from_pubkey(&[1; 32])));
        assert!(h.withheld().is_empty());
    }

    #[test]
    fn the_first_verified_key_keeps_the_address_and_a_shared_one_answers_no_a() {
        let h = decide(&[c(2, Rank::Outside, Some(5)), c(1, Rank::Outside, Some(9))]);
        assert!(h.holds(A, &[2; 32]), "first verified holds, whatever the key order");
        assert!(!h.holds(A, &[1; 32]));
        assert!(!h.answers_a(A, filament_overlay::addr_from_pubkey(&[2; 32])), "shared: AAAA only");
        assert_eq!(h.withheld(), vec![(A, [1; 32], Some([2; 32]))]);
    }

    #[test]
    fn an_owner_device_outranks_an_earlier_outside_key_and_this_device_outranks_all() {
        let h = decide(&[c(1, Rank::Outside, Some(0)), c(2, Rank::Enrolled, Some(7))]);
        assert!(h.holds(A, &[2; 32]));
        let h = decide(&[c(1, Rank::Enrolled, Some(0)), c(2, Rank::This, None)]);
        assert!(h.holds(A, &[2; 32]));
    }

    #[test]
    fn never_verified_owner_devices_fall_to_the_lower_key_and_outside_ones_to_nobody() {
        let h = decide(&[c(9, Rank::Enrolled, None), c(3, Rank::Enrolled, None)]);
        assert!(h.holds(A, &[3; 32]));
        let h = decide(&[c(9, Rank::Outside, None), c(3, Rank::Outside, None)]);
        assert!(!h.holds(A, &[3; 32]) && !h.holds(A, &[9; 32]));
        let h = decide(&[c(9, Rank::Outside, Some(4)), c(3, Rank::Outside, None)]);
        assert!(h.holds(A, &[9; 32]), "a verified key beats one never verified");
    }

    /// A small deterministic generator, so the model test needs no crate.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// Model: keys arrive (verified) in a random order, some are owner
    /// devices, the owner removes some, and the daemon restarts (the ledger
    /// reloads, the keys come back from the store in key order). At every
    /// step: at most one key holds the address; the holder is the earliest
    /// verified of the highest rank among those not removed; a restart never
    /// changes it; a later key of the same rank never takes it; a shared
    /// address never answers `A`.
    #[test]
    fn model_collisions_restarts_and_removal_of_the_holder() {
        let dir = tempfile::tempdir().unwrap();
        for seed in 1..400u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let path = dir.path().join(format!("v4-{seed}.json"));
            let mut ledger = Ledger::load_blocking(Some(path.clone()));
            let n = 2 + rng.below(5) as u8;
            let enrolled: BTreeSet<u8> = (0..n).filter(|_| rng.below(3) == 0).collect();
            let mut removed: BTreeSet<u8> = BTreeSet::new();
            let mut order: Vec<u8> = Vec::new();
            let mut prev: Option<([u8; 32], Rank)> = None;
            for _ in 0..12 {
                match rng.below(4) {
                    0 | 1 => {
                        let k = rng.below(n as u64) as u8;
                        if ledger.saw_blocking(&[k; 32]) {
                            order.push(k);
                        }
                    }
                    2 => {
                        removed.insert(rng.below(n as u64) as u8);
                    }
                    _ => ledger = Ledger::load_blocking(Some(path.clone())),
                }
                let known: Vec<(Ipv4Addr, Claim)> = (0..n)
                    .filter(|k| !removed.contains(k) && (order.contains(k) || enrolled.contains(k)))
                    .map(|k| {
                        let rank = if enrolled.contains(&k) { Rank::Enrolled } else { Rank::Outside };
                        (A, Claim { key: [k; 32], rank, first: ledger.first(&[k; 32]) })
                    })
                    .collect();
                let h = decide(&known);
                let holders: Vec<u8> = (0..n).filter(|k| h.holds(A, &[*k; 32])).collect();
                assert!(holders.len() <= 1, "seed {seed}: two holders {holders:?}");
                let top = known.iter().map(|(_, c)| c.rank).max();
                let expect = known
                    .iter()
                    .filter(|(_, c)| Some(c.rank) == top && c.first.is_some())
                    .min_by_key(|(_, c)| c.first)
                    .map(|(_, c)| c.key)
                    .or_else(|| {
                        (top == Some(Rank::Enrolled))
                            .then(|| known.iter().filter(|(_, c)| Some(c.rank) == top).map(|(_, c)| c.key).min())
                            .flatten()
                    });
                assert_eq!(holders.first().map(|k| [*k; 32]), expect, "seed {seed}");
                // A holder that carried traffic here (verified) keeps it.
                if let (Some((pk, pr)), Some(k)) = (prev, holders.first()) {
                    let still = known.iter().any(|(_, c)| c.key == pk && c.first.is_some());
                    if still && Some(pr) == top {
                        assert_eq!(pk, [*k; 32], "seed {seed}: a later key of the same rank took the address");
                    }
                }
                if known.len() > 1 {
                    for (_, c) in &known {
                        assert!(!h.answers_a(A, filament_overlay::addr_from_pubkey(&c.key)), "seed {seed}: shared answers A");
                    }
                }
                prev = holders.first().map(|k| ([*k; 32], top.unwrap()));
            }
        }
    }

    #[test]
    fn the_ledger_survives_a_restart_and_keeps_first_sight() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v4-held.json");
        let mut l = Ledger::load_blocking(Some(p.clone()));
        assert!(l.saw_blocking(&[7; 32]));
        assert!(l.saw_blocking(&[1; 32]));
        assert!(!l.saw_blocking(&[7; 32]));
        let l = Ledger::load_blocking(Some(p));
        assert!(l.first(&[7; 32]) < l.first(&[1; 32]));
    }

    /// The ledger is written whole: a temporary file renamed over it, never
    /// the file itself truncated and rewritten, so a reader or a crash sees
    /// the old ledger or the new one.
    #[test]
    fn the_ledger_is_replaced_by_a_rename() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v4-held.json");
        let mut l = Ledger::load_blocking(Some(p.clone()));
        l.saw_blocking(&[1; 32]);
        let before = std::fs::metadata(&p).unwrap();
        // A hard link to the old file keeps its contents if it is replaced,
        // and changes with it if it is rewritten in place.
        let old = dir.path().join("old.json");
        std::fs::hard_link(&p, &old).unwrap();
        l.saw_blocking(&[2; 32]);
        assert_eq!(std::fs::read(&old).unwrap().len() as u64, before.len(), "the old file was rewritten in place");
        assert!(Ledger::load_blocking(Some(p.clone())).first(&[2; 32]).is_some());
        assert!(!dir.path().join("v4-held.json.tmp").exists());
        assert!(l.forget_blocking(&[[1; 32]]));
        assert!(!l.forget_blocking(&[[1; 32]]), "nothing left to forget");
        assert_eq!(Ledger::load_blocking(Some(p)).first(&[1; 32]), None);
    }

    #[test]
    fn claims_rank_this_device_and_drop_cut_keys() {
        let mut l = Ledger::default();
        l.saw_blocking(&[1; 32]);
        l.saw_blocking(&[2; 32]);
        let cs = claims(Some([9; 32]), &l, &[[3; 32]], &|ks| {
            ks.iter().map(|k| if *k == [2; 32] { None } else { Some(Rank::Outside) }).collect()
        });
        let keys: Vec<([u8; 32], Rank)> = cs.iter().map(|(_, c)| (c.key, c.rank)).collect();
        assert!(keys.contains(&([9; 32], Rank::This)));
        assert!(keys.contains(&([1; 32], Rank::Outside)) && keys.contains(&([3; 32], Rank::Outside)));
        assert!(!keys.iter().any(|(k, _)| *k == [2; 32]), "a cut key claims nothing");
    }
}
