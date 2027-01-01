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

use crate::objects::{Grantee, Id, Target};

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

/// A `Tag` that counts (signed by a live credential, naming a group of
/// devices): `device` in `group` by the record with `nonce`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagRecord {
    pub device: Id,
    pub group: Id,
    pub nonce: Id,
}

/// An `Untag` that counts: it ends the membership of `device` in `group`
/// that the tag with nonce `of` gave, or (`None`) that its join key gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UntagRecord {
    pub device: Id,
    pub group: Id,
    pub of: Option<Id>,
}

/// What membership is worked out from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub tags: Vec<TagRecord>,
    pub untags: Vec<UntagRecord>,
    /// The groups each live key-joined device was admitted into by its key.
    pub key_groups: BTreeMap<Id, BTreeSet<Id>>,
    /// The live members of the mesh (owner-enrolled or key-joined).
    pub live: BTreeSet<Id>,
    /// The owner-given name of each device that has one.
    pub names: BTreeMap<Id, String>,
    /// Each group's settled name.
    pub group_names: BTreeMap<Id, String>,
    /// Our own mesh's id, and its owner-enrolled live devices.
    pub own_mesh: Id,
    pub owner_enrolled: BTreeSet<Id>,
    /// Members of each linked mesh.
    pub linked: BTreeMap<Id, BTreeSet<Id>>,
}

/// Why a device is in a group: the tags that put it there (by nonce) and
/// whether its join key did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Because {
    pub tags: BTreeSet<Id>,
    pub key: bool,
}

/// The groups of every device, from the records, and the facts they rest on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Membership {
    because: BTreeMap<(Id, Id), Because>,
    groups: BTreeMap<Id, BTreeSet<Id>>,
    facts: Facts,
}

impl Membership {
    /// Each device's groups, a set with no clock: a device is in a group
    /// while a tag of it there stands that no untag names, or while its join
    /// key put it there and no untag of that ends it. A move between groups is
    /// one batch (an untag and a tag, counted whole or not at all), so no view
    /// holds a device in both or in neither. Only live members are in a group.
    pub fn new(facts: Facts) -> Membership {
        let ended = |d: &Id, g: &Id, of: Option<&Id>| {
            facts.untags.iter().any(|u| u.device == *d && u.group == *g && u.of.as_ref() == of)
        };
        let mut because: BTreeMap<(Id, Id), Because> = BTreeMap::new();
        for t in &facts.tags {
            if facts.live.contains(&t.device) && !ended(&t.device, &t.group, Some(&t.nonce)) {
                because.entry((t.device.clone(), t.group.clone())).or_default().tags.insert(t.nonce.clone());
            }
        }
        for (d, gs) in &facts.key_groups {
            if !facts.live.contains(d) {
                continue;
            }
            for g in gs {
                if !ended(d, g, None) {
                    because.entry((d.clone(), g.clone())).or_default().key = true;
                }
            }
        }
        let mut groups: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
        for (d, g) in because.keys() {
            groups.entry(d.clone()).or_default().insert(g.clone());
        }
        Membership { because, groups, facts }
    }

    /// The groups `d` is in now.
    pub fn groups_of(&self, d: &str) -> BTreeSet<Id> {
        self.groups.get(d).cloned().unwrap_or_default()
    }

    /// Why `d` is in `g` now (empty: it is not): what removing it must end.
    pub fn because(&self, d: &str, g: &str) -> Because {
        self.because.get(&(d.to_string(), g.to_string())).cloned().unwrap_or_default()
    }

    /// Every device a record still puts in `g`, member now or not: a tag
    /// that no untag ends (a device whose membership ended keeps its tag,
    /// and is back in the group if it is enrolled again), and a live
    /// key-joined device's key group. What deleting the group must end.
    pub fn standing(&self, g: &str) -> BTreeMap<Id, Because> {
        let ended = |d: &Id, of: Option<&Id>| self.facts.untags.iter().any(|u| u.device == *d && u.group == g && u.of.as_ref() == of);
        let mut out: BTreeMap<Id, Because> = BTreeMap::new();
        for t in self.facts.tags.iter().filter(|t| t.group == g) {
            if !ended(&t.device, Some(&t.nonce)) {
                out.entry(t.device.clone()).or_default().tags.insert(t.nonce.clone());
            }
        }
        for (d, gs) in &self.facts.key_groups {
            if gs.contains(g) && !ended(d, None) {
                out.entry(d.clone()).or_default().key = true;
            }
        }
        out
    }

    /// Every group of devices a record names.
    pub fn group_names(&self) -> BTreeSet<Id> {
        let mut out: BTreeSet<Id> = self.groups.values().flatten().cloned().collect();
        out.extend(self.facts.tags.iter().map(|r| r.group.clone()));
        out.extend(self.facts.untags.iter().map(|r| r.group.clone()));
        out.extend(self.facts.key_groups.values().flatten().cloned());
        out.extend(self.facts.group_names.keys().cloned());
        out
    }

    /// The live members of the mesh.
    pub fn live(&self) -> &BTreeSet<Id> {
        &self.facts.live
    }

    /// THE membership function: the devices `sel` selects now. A group is
    /// named by its id, so a rename changes no rule's reach; a pattern
    /// matches device names and the settled names of groups as they are now.
    pub fn members(&self, sel: Selector<'_>) -> BTreeSet<Id> {
        let live = &self.facts.live;
        let named = |d: &Id| self.groups.get(d).is_some_and(|g| !g.is_empty());
        let group_matches =
            |p: &str, g: &Id| self.facts.group_names.get(g).is_some_and(|n| pattern_matches(p, n));
        match sel {
            Selector::Device(d) => [d.to_string()].into(),
            Selector::Group(g) => live.iter().filter(|d| self.groups.get(*d).is_some_and(|s| s.contains(g))).cloned().collect(),
            Selector::All => live.clone(),
            Selector::Default => live.iter().filter(|d| !named(d)).cloned().collect(),
            Selector::Pattern(p) => live
                .iter()
                .filter(|d| {
                    self.facts.names.get(*d).is_some_and(|n| pattern_matches(p, n))
                        || self.groups.get(*d).is_some_and(|gs| gs.iter().any(|g| group_matches(p, g)))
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

    fn tag(d: &str, g: &str, n: &str) -> TagRecord {
        TagRecord { device: d.into(), group: g.into(), nonce: n.into() }
    }

    fn untag(d: &str, g: &str, of: Option<&str>) -> UntagRecord {
        UntagRecord { device: d.into(), group: g.into(), of: of.map(str::to_string) }
    }

    fn facts(tags: Vec<TagRecord>, untags: Vec<UntagRecord>) -> Facts {
        Facts {
            tags,
            untags,
            live: ["a", "b", "c", "web-1"].iter().map(|s| s.to_string()).collect(),
            names: [("web-1", "web-1"), ("a", "alpha")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            group_names: [("g-web", "web-cache"), ("g-ci", "web-ci"), ("s", "servers")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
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
    fn an_untag_ends_only_the_tag_it_names() {
        // A tag and an untag of it: out. A second tag the untag does not
        // name (a concurrent add): still in. No clock is read.
        let m = Membership::new(facts(vec![tag("a", "s", "n1")], vec![untag("a", "s", Some("n1"))]));
        assert!(m.members(Selector::Group("s")).is_empty());
        let m = Membership::new(facts(vec![tag("a", "s", "n1"), tag("a", "s", "n2")], vec![untag("a", "s", Some("n1"))]));
        assert_eq!(m.members(Selector::Group("s")), ["a".to_string()].into());
        assert_eq!(m.because("a", "s").tags, ["n2".to_string()].into());
        // An untag naming another device's tag ends nothing.
        let m = Membership::new(facts(vec![tag("a", "s", "n1")], vec![untag("b", "s", Some("n1"))]));
        assert_eq!(m.members(Selector::Group("s")), ["a".to_string()].into());
    }

    #[test]
    fn default_and_all_partition_the_live_members() {
        let m = Membership::new(facts(vec![tag("a", "s", "1"), tag("zz", "s", "2")], vec![]));
        assert_eq!(m.members(Selector::Group("s")), ["a".to_string()].into(), "only live members are in a group");
        let d = m.members(Selector::Default);
        assert!(!d.contains("a"));
        let mut union = d.clone();
        union.extend(m.members(Selector::Group("s")));
        assert_eq!(union, m.members(Selector::All));
    }

    #[test]
    fn a_pattern_matches_group_names_and_device_names() {
        let mut f = facts(vec![tag("b", "g-web", "1")], vec![]);
        f.key_groups.insert("c".into(), ["g-ci".to_string()].into());
        let m = Membership::new(f);
        let got = m.members(Selector::Pattern("web-*"));
        assert_eq!(got, ["b", "c", "web-1"].iter().map(|s| s.to_string()).collect());
        assert_eq!(m.members(Selector::Pattern("alp*")), ["a".to_string()].into(), "by owner-given name");
        assert_eq!(m.members(Selector::Group("g-web")), ["b".to_string()].into(), "a group by its id");
    }

    #[test]
    fn an_untag_of_the_key_takes_a_device_out_of_its_keys_group() {
        let mut f = facts(vec![], vec![untag("c", "ci", None)]);
        f.key_groups.insert("c".into(), ["ci".to_string()].into());
        assert!(Membership::new(f).members(Selector::Group("ci")).is_empty());
    }
}
