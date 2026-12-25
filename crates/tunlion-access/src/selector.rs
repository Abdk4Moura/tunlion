//! Selectors: the one place a device's groups are worked out from the group
//! records, and the one function that turns a selector into devices.
//!
//! A rule names who it is about and what it is on with a selector: a device,
//! a group, `@all` (`*`), `@default` (the live members in no named group), a
//! name pattern (`web-*`, matching group names and device names), or a mesh.
//! Rules store the selector, never the devices it matched: [`Membership::members`]
//! recomputes them from the records held now. Every decision, listing and
//! preview asks it, and a source guard (tunlion-source-guards) fails the build
//! if anything else reads the group records to work out membership.
//!
//! Pure: no clock, no store. The engine gathers the facts (which group records
//! count, who is a live member, the owner-given names) and calls this.

use std::collections::{BTreeMap, BTreeSet};

use crate::objects::{Grantee, Id, Target, Time};

/// A selector, borrowed from a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Selector<'a> {
    Device(&'a str),
    Group(&'a str),
    /// `@all`, `*`: every live member.
    All,
    /// `@default`: every live member in no named group.
    Default,
    /// Every live member whose name, or one of whose groups' names, matches.
    Pattern(&'a str),
    /// A mesh by id: our own is its owner-enrolled devices; a linked one its
    /// members as that mesh certified them.
    Mesh(&'a str),
}

impl Grantee {
    /// This grantee as a selector.
    pub fn selector(&self) -> Selector<'_> {
        match self {
            Grantee::Device(d) => Selector::Device(d),
            Grantee::Group(g) => Selector::Group(g),
            Grantee::All => Selector::All,
            Grantee::Default => Selector::Default,
            Grantee::Pattern(p) => Selector::Pattern(p),
            Grantee::Mesh(m) => Selector::Mesh(m),
        }
    }
}

impl Target {
    /// This target as a selector of devices; `None` for a service or a
    /// service group, which select services, not devices.
    pub fn selector(&self) -> Option<Selector<'_>> {
        match self {
            Target::Device(d) => Some(Selector::Device(d)),
            Target::Group(g) => Some(Selector::Group(g)),
            Target::All => Some(Selector::All),
            Target::Default => Some(Selector::Default),
            Target::Pattern(p) => Some(Selector::Pattern(p)),
            Target::Service(..) | Target::ServiceGroup(_) => None,
        }
    }
}

/// One group record that counts (signed by a live credential, naming a group
/// of devices): `device` put in (`member`) or taken out of `group` as of `at`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRecord {
    pub device: Id,
    pub group: Id,
    pub at: Time,
    pub member: bool,
}

/// What membership is worked out from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// The group records that count.
    pub records: Vec<GroupRecord>,
    /// The groups each live key-joined device was admitted into by its key.
    pub key_groups: BTreeMap<Id, BTreeSet<Id>>,
    /// The live members of the mesh (owner-enrolled or key-joined).
    pub live: BTreeSet<Id>,
    /// The owner-given name of each device that has one.
    pub names: BTreeMap<Id, String>,
    /// Our own mesh's id, and its owner-enrolled live devices.
    pub own_mesh: Id,
    pub owner_enrolled: BTreeSet<Id>,
    /// Members of each linked mesh.
    pub linked: BTreeMap<Id, BTreeSet<Id>>,
}

/// The groups of every device, from the records, and the facts they rest on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Membership {
    groups: BTreeMap<Id, BTreeSet<Id>>,
    facts: Facts,
}

impl Membership {
    /// Each device's groups. Per (device, group) the newest record decides,
    /// and a removal wins a tie; a key's group counts unless the newest record
    /// for it is a removal. A move between groups is one batch (a removal and
    /// an addition, counted whole or not at all), so no view holds a device
    /// in both or in neither. Only live members are in a group.
    pub fn new(facts: Facts) -> Membership {
        let mut newest: BTreeMap<(&Id, &Id), (Time, bool)> = BTreeMap::new();
        for r in &facts.records {
            let e = newest.entry((&r.device, &r.group)).or_insert((r.at, r.member));
            // A later record replaces; at the same time a removal wins.
            if r.at > e.0 || (r.at == e.0 && !r.member) {
                *e = (r.at, r.member);
            }
        }
        let mut groups: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
        for ((d, g), (_, member)) in &newest {
            if *member && facts.live.contains(*d) {
                groups.entry((*d).clone()).or_default().insert((*g).clone());
            }
        }
        for (d, gs) in &facts.key_groups {
            if !facts.live.contains(d) {
                continue;
            }
            for g in gs {
                if newest.get(&(d, g)).is_none_or(|(_, member)| *member) {
                    groups.entry(d.clone()).or_default().insert(g.clone());
                }
            }
        }
        Membership { groups, facts }
    }

    /// The groups `d` is in now.
    pub fn groups_of(&self, d: &str) -> BTreeSet<Id> {
        self.groups.get(d).cloned().unwrap_or_default()
    }

    /// Every named group of devices that has a member or a record now.
    pub fn group_names(&self) -> BTreeSet<Id> {
        let mut out: BTreeSet<Id> = self.groups.values().flatten().cloned().collect();
        out.extend(self.facts.records.iter().map(|r| r.group.clone()));
        out.extend(self.facts.key_groups.values().flatten().cloned());
        out
    }

    /// The live members of the mesh.
    pub fn live(&self) -> &BTreeSet<Id> {
        &self.facts.live
    }

    /// THE membership function: the devices `sel` selects now.
    pub fn members(&self, sel: Selector<'_>) -> BTreeSet<Id> {
        let live = &self.facts.live;
        let named = |d: &Id| self.groups.get(d).is_some_and(|g| !g.is_empty());
        match sel {
            Selector::Device(d) => [d.to_string()].into(),
            Selector::Group(g) => live.iter().filter(|d| self.groups.get(*d).is_some_and(|s| s.contains(g))).cloned().collect(),
            Selector::All => live.clone(),
            Selector::Default => live.iter().filter(|d| !named(d)).cloned().collect(),
            Selector::Pattern(p) => live
                .iter()
                .filter(|d| {
                    self.facts.names.get(*d).is_some_and(|n| pattern_matches(p, n))
                        || self.groups.get(*d).is_some_and(|gs| gs.iter().any(|g| pattern_matches(p, g)))
                })
                .cloned()
                .collect(),
            Selector::Mesh(m) if m == self.facts.own_mesh => self.facts.owner_enrolled.clone(),
            Selector::Mesh(m) => self.facts.linked.get(m).cloned().unwrap_or_default(),
        }
    }
}

/// Does `name` match `pattern`? `*` matches any run of characters, every
/// other character itself, case folded; the whole name must match. Which
/// patterns a rule may store is `tunlion_objects::pattern_ok`.
pub fn pattern_matches(pattern: &str, name: &str) -> bool {
    let p: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let n: Vec<u8> = name.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let (mut pi, mut ni, mut star, mut mark) = (0usize, 0usize, None::<usize>, 0usize);
    while ni < n.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = ni;
        } else if pi < p.len() && p[pi] == n[ni] {
            pi += 1;
            ni += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|b| *b == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(d: &str, g: &str, at: Time, member: bool) -> GroupRecord {
        GroupRecord { device: d.into(), group: g.into(), at, member }
    }

    fn facts(records: Vec<GroupRecord>) -> Facts {
        Facts {
            records,
            live: ["a", "b", "c", "web-1"].iter().map(|s| s.to_string()).collect(),
            names: [("web-1", "web-1"), ("a", "alpha")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            ..Facts::default()
        }
    }

    #[test]
    fn patterns_match_whole_names_with_star_as_any_run() {
        for (p, n, want) in [
            ("web-*", "web-1", true),
            ("web-*", "web-", true),
            ("web-*", "web", false),
            ("web-*", "aweb-1", false),
            ("*-db", "pg-db", true),
            ("*", "anything", true),
            ("a*b*c", "aXbYc", true),
            ("a*b*c", "aXbY", false),
            ("WEB-*", "web-2", true),
        ] {
            assert_eq!(pattern_matches(p, n), want, "{p} {n}");
        }
    }

    #[test]
    fn the_newest_record_decides_and_a_removal_wins_a_tie() {
        let m = Membership::new(facts(vec![rec("a", "s", 1, true), rec("a", "s", 2, false), rec("b", "s", 3, true), rec("b", "s", 3, false)]));
        assert!(m.members(Selector::Group("s")).is_empty());
        let m = Membership::new(facts(vec![rec("a", "s", 2, true), rec("a", "s", 1, false)]));
        assert_eq!(m.members(Selector::Group("s")), ["a".to_string()].into());
    }

    #[test]
    fn default_and_all_partition_the_live_members() {
        let m = Membership::new(facts(vec![rec("a", "s", 1, true), rec("zz", "s", 1, true)]));
        assert_eq!(m.members(Selector::Group("s")), ["a".to_string()].into(), "only live members are in a group");
        let d = m.members(Selector::Default);
        assert!(!d.contains("a"));
        let mut union = d.clone();
        union.extend(m.members(Selector::Group("s")));
        assert_eq!(union, m.members(Selector::All));
    }

    #[test]
    fn a_pattern_matches_group_names_and_device_names() {
        let mut f = facts(vec![rec("b", "web-cache", 1, true)]);
        f.key_groups.insert("c".into(), ["web-ci".to_string()].into());
        let m = Membership::new(f);
        let got = m.members(Selector::Pattern("web-*"));
        assert_eq!(got, ["b", "c", "web-1"].iter().map(|s| s.to_string()).collect());
        assert_eq!(m.members(Selector::Pattern("alp*")), ["a".to_string()].into(), "by owner-given name");
    }

    #[test]
    fn a_removal_takes_a_device_out_of_its_keys_group() {
        let mut f = facts(vec![rec("c", "ci", 5, false)]);
        f.key_groups.insert("c".into(), ["ci".to_string()].into());
        assert!(Membership::new(f).members(Selector::Group("ci")).is_empty());
    }
}
