//! Names for shared services and devices (design section 8). Mirrors
//! `resolve` in `proofs/access_model.py`.
//!
//! A viewer resolves a name against the live services it holds (device,
//! service id, the name the device chose) and its OWN petnames for devices,
//! which are local and never received. Grants name the service id, so access
//! never depends on a name: this only says which service a name means.
//!
//! - A petname is the viewer's own and wins over any name a service chose.
//! - `name.petname` is that device's service of that name.
//! - A bare name resolves only when exactly one service has it; a clash
//!   resolves to neither (qualify it), so the answer never depends on the
//!   order services arrived.
//! - Names compare lower-case; a name that is not a DNS label (a dot, a
//!   space, anything but a-z, 0-9 and inner hyphens) never resolves.

use std::collections::{BTreeMap, BTreeSet};

use crate::objects::Id;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolved {
    Device(Id),
    Service(Id, Id),
}

/// A DNS label, already lower-case.
pub fn label_ok(x: &str) -> bool {
    !x.is_empty()
        && x.len() <= 63
        && x.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && !x.starts_with('-')
        && !x.ends_with('-')
}

/// Resolve `q` for a viewer holding `services` (device, service id, name) and
/// its own `petnames` (device -> petname).
pub fn resolve(q: &str, services: &[(Id, Id, String)], petnames: &BTreeMap<Id, String>) -> Option<Resolved> {
    let q = q.to_lowercase();
    let mut pets: BTreeMap<String, BTreeSet<&Id>> = BTreeMap::new();
    for (d, p) in petnames {
        pets.entry(p.to_lowercase()).or_default().insert(d);
    }
    if let Some(devs) = pets.get(&q) {
        return single(devs).map(|d| Resolved::Device(d.clone()));
    }
    let svcs: Vec<(&Id, &Id, String)> = services
        .iter()
        .map(|(d, sid, n)| (d, sid, n.to_lowercase()))
        .filter(|(_, _, n)| label_ok(n))
        .collect();
    let mut cands: BTreeSet<(&Id, &Id)> = svcs.iter().filter(|(_, _, n)| *n == q).map(|(d, s, _)| (*d, *s)).collect();
    if cands.is_empty() {
        if let Some((name, pet)) = q.rsplit_once('.') {
            if let Some(d) = pets.get(pet).and_then(single) {
                cands = svcs.iter().filter(|(dd, _, n)| *dd == d && n.as_str() == name).map(|(d, s, _)| (*d, *s)).collect();
            }
        }
    }
    single(&cands).map(|(d, s)| Resolved::Service((*d).clone(), (*s).clone()))
}

fn single<T: Copy>(set: &BTreeSet<T>) -> Option<T> {
    let mut it = set.iter();
    match (it.next(), it.next()) {
        (Some(x), None) => Some(*x),
        _ => None,
    }
}
