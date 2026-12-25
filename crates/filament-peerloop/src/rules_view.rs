//! The rules, the groups and a change's effect, as the CLI's `rules`,
//! `groups` and `--preview` show them (the groups-and-rules brief, section 6).
//!
//! Every device list here comes from the engine's one membership function
//! (`tunlion_access::selector`, through [`Engine::members`]); nothing here
//! reads the group records. Pure over the store, this device's local state
//! and the time.

use std::collections::{BTreeMap, BTreeSet};

use tunlion_access::{Ask, Engine, Selector, Service, Verb as AccessVerb};
use tunlion_objects::{DeviceKey, Grant, GrantVerb, Grantee, Hash, Object, PublicKey, Signed, Store, Target, Verb};

use crate::access_store::{
    bridge_with, convert_grantee, convert_target, convert_verb, device_id, grant_rows, parse_device_id, LocalState,
};

/// Grant or never.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleKind {
    Grant,
    Never,
}

impl RuleKind {
    pub fn word(self) -> &'static str {
        match self {
            RuleKind::Grant => "grant",
            RuleKind::Never => "never",
        }
    }
}

/// One rule with its reach now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleRow {
    /// What `revoke` takes.
    pub name: Hash,
    pub kind: RuleKind,
    pub who: Grantee,
    /// The verb as `grant` takes it (`shell`, `connect`, `route:<cidr>`).
    pub verb: String,
    pub on: Target,
    pub until: Option<u64>,
    pub accounts: Option<tunlion_objects::Accounts>,
    pub who_matches: BTreeSet<DeviceKey>,
    pub on_matches: BTreeSet<DeviceKey>,
    /// The nevers that cut this grant now.
    pub overridden_by: Vec<Hash>,
    pub signer: PublicKey,
    /// `counts`, `ended` or `revoked` (the CLI adds `queued` rows).
    pub state: &'static str,
}

fn keys(ids: &BTreeSet<String>) -> BTreeSet<DeviceKey> {
    ids.iter().filter_map(|i| parse_device_id(i)).collect()
}

/// The devices `who` selects now.
pub fn who_matches(engine: &Engine, who: &Grantee) -> BTreeSet<DeviceKey> {
    keys(&engine.members(convert_grantee(who).selector()))
}

/// The devices `on` is on now: a selector's devices, a service's device, or
/// the devices holding a service of a group of services.
pub fn on_matches(engine: &Engine, store: &Store, on: &Target) -> BTreeSet<DeviceKey> {
    match on {
        Target::Service(d, _) => [*d].into(),
        Target::ServiceGroup(g) => service_group_members(store, g).into_iter().map(|(d, _)| d).collect(),
        other => {
            let t = convert_target(other);
            t.selector().map(|sel| keys(&engine.members(sel))).unwrap_or_default()
        }
    }
}

/// The services in a group of services, as (device, service).
pub fn service_group_members(store: &Store, group: &str) -> BTreeSet<(DeviceKey, String)> {
    let mut out = BTreeSet::new();
    for (_, s) in store.iter() {
        let items: Vec<&Object> = match &s.object {
            Object::Batch { items } => items.iter().map(|i| &i.object).collect(),
            o => vec![o],
        };
        for o in items {
            if let Object::SvcTag { device, service, group: g } = o {
                if g == group {
                    out.insert((*device, service.clone()));
                }
            }
        }
    }
    out
}

/// Every held never, by name (a batch item by its item name), with its signer.
fn held_nevers(store: &Store) -> Vec<(Hash, Object, PublicKey)> {
    let mut out = Vec::new();
    for (h, s) in store.iter() {
        match &s.object {
            o @ Object::Never { .. } => out.push((*h, o.clone(), s.signer.clone())),
            Object::Batch { items } => {
                for it in items {
                    if matches!(it.object, Object::Never { .. }) {
                        out.push((Signed::item_name(&it.object, &s.signer), it.object.clone(), s.signer.clone()));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn verb_name(v: Verb) -> &'static str {
    match v {
        Verb::Files => "files",
        Verb::Folders => "folders",
        Verb::Shell => "shell",
    }
}

/// The engine's never for a held one, as signed by `signer`.
fn engine_never(o: &Object, signer: &PublicKey) -> Option<tunlion_access::Object> {
    let Object::Never { who, verb, on } = o else { return None };
    Some(tunlion_access::Object::Never {
        who: convert_grantee(who),
        verb: convert_verb(*verb),
        on: convert_target(on),
        signer: tunlion_access::Signer::Credential(crate::access_store::cred_id(signer)),
    })
}

/// Every rule this device holds, grants then nevers, each with who and what
/// it reaches now and the nevers that cut a grant.
pub fn rule_rows(store: &Store, me: Option<&DeviceKey>, local: &LocalState, clock_now: u64) -> Vec<RuleRow> {
    let Some((b, now)) = bridge_with(store, me, local, clock_now, &[]) else { return Vec::new() };
    let engine = b.engine(now);
    let nevers: Vec<(Hash, Object, PublicKey, bool, BTreeSet<DeviceKey>, BTreeSet<DeviceKey>)> = held_nevers(store)
        .into_iter()
        .map(|(h, o, pk)| {
            let Object::Never { who, on, .. } = &o else { unreachable!() };
            let live = engine.cred_ok(&tunlion_access::Signer::Credential(crate::access_store::cred_id(&pk)));
            let revoked = engine_never(&o, &pk).is_some_and(|n| engine.is_never_revoked(&n));
            let (w, t) = (who_matches(&engine, who), on_matches(&engine, store, on));
            (h, o, pk, live && !revoked, w, t)
        })
        .collect();
    let mut out = Vec::new();
    for r in grant_rows(store, me, local, now) {
        let w = who_matches(&engine, &r.grant.from);
        let t = on_matches(&engine, store, &r.grant.target);
        let overridden_by = match &r.grant.verb {
            GrantVerb::Use(v) => nevers
                .iter()
                .filter(|(_, o, _, counts, nw, nt)| {
                    *counts
                        && matches!(o, Object::Never { verb, .. } if verb == v)
                        && nw.intersection(&w).next().is_some()
                        && nt.intersection(&t).next().is_some()
                })
                .map(|(h, ..)| *h)
                .collect(),
            _ => Vec::new(),
        };
        let state = if r.revoked {
            "revoked"
        } else if r.counts() {
            "counts"
        } else {
            "ended"
        };
        let Grant { from, verb, target, until, accounts, .. } = r.grant.clone();
        out.push(RuleRow {
            name: r.name,
            kind: RuleKind::Grant,
            who: from,
            verb: crate::owner_words::grant_verb_name(&verb),
            on: target,
            until,
            accounts,
            who_matches: w,
            on_matches: t,
            overridden_by,
            signer: r.signer,
            state,
        });
    }
    for (h, o, pk, counts, w, t) in nevers {
        let Object::Never { who, verb, on } = o else { continue };
        let revoked = engine_never(&Object::Never { who: who.clone(), verb, on: on.clone() }, &pk)
            .is_some_and(|n| engine.is_never_revoked(&n));
        out.push(RuleRow {
            name: h,
            kind: RuleKind::Never,
            who,
            verb: verb_name(verb).into(),
            on,
            until: None,
            accounts: None,
            who_matches: w,
            on_matches: t,
            overridden_by: Vec::new(),
            signer: pk,
            state: if revoked {
                "revoked"
            } else if counts {
                "counts"
            } else {
                "ended"
            },
        });
    }
    out
}

/// A group, its kind and its members now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRow {
    pub name: String,
    /// `devices` or `services`.
    pub kind: &'static str,
    /// Devices, for a group of devices.
    pub members: BTreeSet<DeviceKey>,
    /// (device, service), for a group of services.
    pub services: BTreeSet<(DeviceKey, String)>,
}

/// Every named group (of devices, then of services), and the computed
/// `@default` and `@all` members.
pub fn group_rows(
    store: &Store,
    me: Option<&DeviceKey>,
    local: &LocalState,
    clock_now: u64,
) -> (Vec<GroupRow>, BTreeSet<DeviceKey>, BTreeSet<DeviceKey>) {
    let Some((b, now)) = bridge_with(store, me, local, clock_now, &[]) else {
        return (Vec::new(), BTreeSet::new(), BTreeSet::new());
    };
    let engine = b.engine(now);
    let mut rows: Vec<GroupRow> = engine
        .membership()
        .group_names()
        .into_iter()
        .map(|g| GroupRow {
            members: keys(&engine.members(Selector::Group(&g))),
            name: g,
            kind: "devices",
            services: BTreeSet::new(),
        })
        .collect();
    let mut svc_groups = BTreeSet::new();
    for (_, s) in store.iter() {
        let items: Vec<&Object> = match &s.object {
            Object::Batch { items } => items.iter().map(|i| &i.object).collect(),
            o => vec![o],
        };
        for o in items {
            if let Object::SvcTag { group, .. } = o {
                svc_groups.insert(group.clone());
            }
        }
    }
    for g in svc_groups {
        rows.push(GroupRow {
            services: service_group_members(store, &g),
            name: g,
            kind: "services",
            members: BTreeSet::new(),
        });
    }
    let default = keys(&engine.members(Selector::Default));
    let all = keys(&engine.members(Selector::All));
    (rows, default, all)
}

/// One access a change gives or takes: `device` may (or may no longer) `verb`
/// on `on`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Change {
    pub device: DeviceKey,
    pub on: DeviceKey,
    pub verb: String,
}

/// What signing `extra` would change: the accesses it gives and takes, over
/// the pairs it can touch (`subjects` x `targets`, both sides when the
/// change moves a device between groups). `None` when nothing here could
/// sign it.
pub fn preview(
    store: &Store,
    me: Option<&DeviceKey>,
    local: &LocalState,
    clock_now: u64,
    extra: &[Object],
) -> Option<(Vec<Change>, Vec<Change>)> {
    let (before, now) = bridge_with(store, me, local, clock_now, &[])?;
    let (after, _) = bridge_with(store, me, local, clock_now, extra)?;
    let (eb, ea) = (before.engine(now), after.engine(now));
    // The pairs a change can touch: a rule's selected devices on each side
    // (before and after), and for a group change every pair the moved device
    // is in.
    let mut pairs: BTreeSet<(DeviceKey, DeviceKey)> = BTreeSet::new();
    let everyone: BTreeSet<DeviceKey> =
        keys(&eb.members(Selector::All)).union(&keys(&ea.members(Selector::All))).copied().collect();
    let mut asks: BTreeSet<(Option<DeviceKey>, String)> = BTreeSet::new();
    for o in extra {
        match o {
            Object::Grant(g) => {
                let w: BTreeSet<DeviceKey> = who_matches(&eb, &g.from).union(&who_matches(&ea, &g.from)).copied().collect();
                let t: BTreeSet<DeviceKey> =
                    on_matches(&eb, store, &g.target).union(&on_matches(&ea, store, &g.target)).copied().collect();
                for s in &w {
                    for d in &t {
                        pairs.insert((*s, *d));
                    }
                }
                match (&g.verb, &g.target) {
                    (GrantVerb::Use(v), _) => {
                        asks.insert((None, verb_name(*v).into()));
                    }
                    (GrantVerb::Connect, Target::Service(d, svc)) => {
                        asks.insert((Some(*d), svc.clone()));
                    }
                    (GrantVerb::Connect, Target::ServiceGroup(grp)) => {
                        for (d, svc) in service_group_members(store, grp) {
                            asks.insert((Some(d), svc));
                        }
                    }
                    _ => {}
                }
            }
            Object::Never { who, verb, on } => {
                let w: BTreeSet<DeviceKey> = who_matches(&eb, who).union(&who_matches(&ea, who)).copied().collect();
                let t: BTreeSet<DeviceKey> = on_matches(&eb, store, on).union(&on_matches(&ea, store, on)).copied().collect();
                for s in &w {
                    for d in &t {
                        pairs.insert((*s, *d));
                    }
                }
                asks.insert((None, verb_name(*verb).into()));
            }
            Object::Tag { device, .. } | Object::Untag { device, .. } => {
                for x in &everyone {
                    pairs.insert((*device, *x));
                    pairs.insert((*x, *device));
                }
                for v in [Verb::Files, Verb::Folders, Verb::Shell] {
                    asks.insert((None, verb_name(v).into()));
                }
            }
            _ => {}
        }
    }
    let mut gains = Vec::new();
    let mut loses = Vec::new();
    for (s, t) in pairs {
        if s == t {
            continue;
        }
        let (sid, tid) = (device_id(&s), device_id(&t));
        for (svc_dev, word) in &asks {
            let ask = match svc_dev {
                None => Ask::Use(match word.as_str() {
                    "files" => AccessVerb::Files,
                    "folders" => AccessVerb::Folders,
                    _ => AccessVerb::Shell,
                }),
                Some(d) if *d == t => Ask::Connect(Service::Named(word.clone())),
                Some(_) => continue,
            };
            let verb = if svc_dev.is_some() { format!("connect:{word}") } else { word.clone() };
            match (eb.decide(&tid, &sid, &ask).0, ea.decide(&tid, &sid, &ask).0) {
                (false, true) => gains.push(Change { device: s, on: t, verb }),
                (true, false) => loses.push(Change { device: s, on: t, verb }),
                _ => {}
            }
        }
    }
    gains.sort();
    loses.sort();
    Some((gains, loses))
}

/// The rule names that refuse `verb` on `target` to `subject` now: the nevers
/// that name both. Empty when no never decides it (a refusal for want of a
/// grant has no rule to name).
pub fn refusing_rules(
    store: &Store,
    me: Option<&DeviceKey>,
    local: &LocalState,
    clock_now: u64,
    target: &DeviceKey,
    subject: &DeviceKey,
    verb: Verb,
) -> Vec<Hash> {
    let Some((b, now)) = bridge_with(store, me, local, clock_now, &[]) else { return Vec::new() };
    let engine = b.engine(now);
    let cut: Vec<tunlion_access::Object> =
        engine.never_rules(&device_id(target), &device_id(subject), convert_verb(verb)).cloned().collect();
    held_nevers(store)
        .into_iter()
        .filter(|(_, o, pk)| engine_never(o, pk).is_some_and(|n| cut.contains(&n)))
        .map(|(h, ..)| h)
        .collect()
}

/// Every group name the store's records mention, with its kind: `devices`
/// for a `Tag`, `Untag` or a join key's group, `services` for an `SvcTag`.
/// A name used both ways is in both sets.
pub fn group_kinds(store: &Store) -> (BTreeSet<String>, BTreeSet<String>) {
    let (mut devices, mut services) = (BTreeSet::new(), BTreeSet::new());
    for (_, s) in store.iter() {
        let items: Vec<&Object> = match &s.object {
            Object::Batch { items } => items.iter().map(|i| &i.object).collect(),
            o => vec![o],
        };
        for o in items {
            match o {
                Object::Tag { group, .. } | Object::Untag { group, .. } => {
                    devices.insert(group.clone());
                }
                Object::AuthKey { groups, .. } => devices.extend(groups.iter().cloned()),
                Object::SvcTag { group, .. } => {
                    services.insert(group.clone());
                }
                _ => {}
            }
        }
    }
    (devices, services)
}

/// The groups of every live member now, by device.
pub fn device_groups(store: &Store, me: Option<&DeviceKey>, local: &LocalState, clock_now: u64) -> BTreeMap<DeviceKey, BTreeSet<String>> {
    let Some((b, now)) = bridge_with(store, me, local, clock_now, &[]) else { return BTreeMap::new() };
    let engine = b.engine(now);
    let m = engine.membership();
    m.live().iter().filter_map(|d| parse_device_id(d).map(|k| (k, m.groups_of(d)))).collect()
}
