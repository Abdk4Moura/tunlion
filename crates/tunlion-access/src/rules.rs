//! Rules as they are made: the onboarding posture, and the typing of groups
//! (design sections 2 and 7). Follows `rule_ok` and `posture_grants` in
//! `proofs/access_model.py`.

use std::collections::BTreeMap;

use crate::objects::*;

/// What a group holds. A name not yet used is free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupKind {
    Devices,
    Services,
}

/// The onboarding answer: "What should your devices be able to do with each
/// other?"
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Posture {
    /// Send files (recommended).
    Files,
    /// Files and shared folders.
    Folders,
    /// Everything, including shell (homelabs).
    Shell,
}

impl Posture {
    pub const ALL: [Posture; 3] = [Posture::Files, Posture::Folders, Posture::Shell];

    pub fn name(self) -> &'static str {
        match self {
            Posture::Files => "files",
            Posture::Folders => "folders",
            Posture::Shell => "shell",
        }
    }

    pub fn parse(s: &str) -> Option<Posture> {
        Posture::ALL.into_iter().find(|p| p.name() == s)
    }

    pub fn verbs(self) -> &'static [Verb] {
        match self {
            Posture::Files => &[Verb::Files],
            Posture::Folders => &[Verb::Files, Verb::Folders],
            Posture::Shell => &[Verb::Files, Verb::Folders, Verb::Shell],
        }
    }

    /// The grants it makes: Everyone may use each verb on every device, until
    /// revoked.
    pub fn grants(self, signer: &Signer) -> Vec<Grant> {
        self.verbs()
            .iter()
            .map(|v| Grant {
                from: Grantee::All,
                verb: GrantVerb::Use(*v),
                target: Target::All,
                until: FOREVER,
                signer: signer.clone(),
            })
            .collect()
    }
}

fn verb_name(v: &GrantVerb) -> String {
    match v {
        GrantVerb::Use(Verb::Files) => "files".into(),
        GrantVerb::Use(Verb::Folders) => "folders".into(),
        GrantVerb::Use(Verb::Shell) => "shell".into(),
        GrantVerb::Connect => "connect".into(),
        GrantVerb::Route(p) => format!("route {p}"),
    }
}

/// Is a rule well typed against the groups in use? `None`, or the plain
/// sentence that refuses it when it is made.
pub fn rule_ok(from: &Grantee, verb: &GrantVerb, target: &Target, kinds: &BTreeMap<Id, GroupKind>) -> Option<String> {
    let kind = |g: &Id| kinds.get(g).copied();
    if let Grantee::Group(g) = from {
        if kind(g) == Some(GroupKind::Services) {
            return Some(format!("{g} is a group of services; a rule is from devices or a group of devices"));
        }
    }
    if *verb == GrantVerb::Connect {
        return match target {
            Target::Group(g) => {
                Some(format!("connect is to a service; {g} is a group of devices (use a group of services)"))
            }
            Target::ServiceGroup(g) if kind(g) == Some(GroupKind::Devices) => {
                Some(format!("{g} is a group of devices, not of services"))
            }
            _ => None,
        };
    }
    let v = verb_name(verb);
    match target {
        Target::Service(..) | Target::ServiceGroup(_) => Some(format!("{v} is used on devices, not on a service")),
        Target::Group(g) if kind(g) == Some(GroupKind::Services) => {
            Some(format!("{g} is a group of services; {v} is used on devices"))
        }
        _ => None,
    }
}

/// The kinds of the groups `objects` use: a tag makes a group of devices, a
/// service tag a group of services (the first use decides; the store refuses
/// the other kind afterwards through `rule_ok`).
pub fn group_kinds(objects: &[Object]) -> BTreeMap<Id, GroupKind> {
    let mut kinds = BTreeMap::new();
    for o in Object::expand(objects) {
        match o {
            Object::Tag { group, .. } => {
                kinds.entry(group).or_insert(GroupKind::Devices);
            }
            Object::SvcTag { group, .. } => {
                kinds.entry(group).or_insert(GroupKind::Services);
            }
            Object::AuthKey { groups, .. } => {
                for g in groups {
                    kinds.entry(g).or_insert(GroupKind::Devices);
                }
            }
            _ => {}
        }
    }
    kinds
}
