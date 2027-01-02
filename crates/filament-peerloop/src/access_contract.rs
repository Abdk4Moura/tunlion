//! The access JSON contract (the groups-and-rules brief, section 6;
//! fixtures in desktop/common/access-contract): `rules`, `groups`, a change's
//! preview, and the changes themselves, built once here so the CLI's `--json`
//! and the core's FFI (the phone) say the same thing. Names come from the
//! caller ([`Labels`]): every device list comes from `rules_view`, that is
//! from the engine's one membership function.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};
use tunlion_objects::{DeviceKey, Ends, Grant, GrantVerb, Grantee, GroupId, Hash, Object, Prefix, Target, Verb};

use crate::access_store::{device_id, group_display, group_id, hash_id, parse_device_id, parse_group_id, GroupLabel, LocalState};
use crate::rules_view::{self, Change, RuleKind, RuleRow};

/// How the caller names devices and groups.
pub struct Labels<'a> {
    pub device: &'a dyn Fn(&DeviceKey) -> String,
    pub groups: BTreeMap<GroupId, String>,
    /// This mesh (the store's root): the mesh grantee that names it is the
    /// owner's own devices (`expose --peer mine`), not a linked mesh.
    pub own_mesh: Option<Hash>,
}

impl Labels<'_> {
    pub fn group(&self, g: &GroupId) -> String {
        group_display(&self.groups, g)
    }
}

/// A selector in a sentence.
pub fn who_words(g: &Grantee, l: &Labels) -> String {
    match g {
        Grantee::Device(d) => (l.device)(d),
        Grantee::Group(n) => l.group(n),
        Grantee::All => "everyone".into(),
        Grantee::Default => "@default".into(),
        Grantee::Pattern(p) => p.clone(),
        Grantee::Mesh(m) if l.own_mesh.as_ref() == Some(m) => crate::owner_words::OWN_DEVICES.into(),
        Grantee::Mesh(m) => format!("mesh {}", &hash_id(m)[..12]),
    }
}

pub fn on_words(t: &Target, l: &Labels) -> String {
    match t {
        Target::Device(d) => (l.device)(d),
        Target::Group(n) => l.group(n),
        Target::All => "every device".into(),
        Target::Default => "@default".into(),
        Target::Pattern(p) => p.clone(),
        Target::Service(d, s) => format!("{s} on {}", (l.device)(d)),
        Target::ServiceGroup(n) => format!("services in {}", l.group(n)),
    }
}

/// "everyone may open a shell on servers", "guests never open a shell on
/// servers". `verb` as `grant` takes it.
pub fn rule_sentence(kind: RuleKind, who: &Grantee, verb: &str, on: &Target, l: &Labels) -> String {
    // A never on @all covers paired people too, and says so.
    if kind == RuleKind::Never && *who == Grantee::All {
        let phrase = match verb {
            "files" => "never sends files to",
            "folders" => "never opens folders on",
            _ => "never opens a shell on",
        };
        return crate::owner_words::shown(&format!("everyone, including paired people, {phrase} {}", on_words(on, l)));
    }
    let phrase = match (kind, verb) {
        (RuleKind::Grant, "files") => "may send files to".to_string(),
        (RuleKind::Grant, "folders") => "may open folders on".into(),
        (RuleKind::Grant, "shell") => "may open a shell on".into(),
        (RuleKind::Grant, "connect") => "may connect to".into(),
        (RuleKind::Grant, v) => format!("may {} through", v.replacen(':', " ", 1)),
        (RuleKind::Never, "files") => "never send files to".into(),
        (RuleKind::Never, "folders") => "never open folders on".into(),
        (RuleKind::Never, _) => "never open a shell on".into(),
    };
    crate::owner_words::shown(&format!("{} {phrase} {}", who_words(who, l), on_words(on, l)))
}

pub fn group_json(g: &GroupId, l: &Labels) -> Value {
    json!({"type": "group", "name": l.group(g), "id": group_id(g)})
}

pub fn who_json(g: &Grantee, l: &Labels) -> Value {
    match g {
        Grantee::Device(d) => json!({"type": "device", "name": (l.device)(d), "key": device_id(d)}),
        Grantee::Group(n) => group_json(n, l),
        Grantee::All => json!({"type": "all"}),
        Grantee::Default => json!({"type": "default"}),
        Grantee::Pattern(p) => json!({"type": "pattern", "name": p}),
        Grantee::Mesh(m) => json!({"type": "mesh", "name": hash_id(m), "mine": l.own_mesh.as_ref() == Some(m)}),
    }
}

pub fn on_json(t: &Target, l: &Labels) -> Value {
    match t {
        Target::Device(d) => json!({"type": "device", "name": (l.device)(d), "key": device_id(d)}),
        Target::Group(n) => group_json(n, l),
        Target::All => json!({"type": "all"}),
        Target::Default => json!({"type": "default"}),
        Target::Pattern(p) => json!({"type": "pattern", "name": p}),
        Target::Service(d, s) => json!({"type": "service", "name": (l.device)(d), "key": device_id(d), "service": s}),
        Target::ServiceGroup(n) => json!({"type": "service_group", "name": l.group(n), "id": group_id(n)}),
    }
}

/// A selector from the contract's JSON (`{"type": ..}`): a device by its
/// `key`, a group by its `id`. The inverse of [`who_json`] and [`on_json`].
pub fn who_of(v: &Value) -> Result<Grantee, String> {
    Ok(match v["type"].as_str().unwrap_or_default() {
        "device" => Grantee::Device(key_of(v)?),
        "group" => Grantee::Group(id_of(v)?),
        "all" => Grantee::All,
        "default" => Grantee::Default,
        "pattern" => Grantee::Pattern(pattern_of(v)?),
        other => return Err(format!("who cannot be {other:?}: a device, a group, all, default or a pattern")),
    })
}

pub fn on_of(v: &Value) -> Result<Target, String> {
    Ok(match v["type"].as_str().unwrap_or_default() {
        "device" => Target::Device(key_of(v)?),
        "group" => Target::Group(id_of(v)?),
        "all" => Target::All,
        "default" => Target::Default,
        "pattern" => Target::Pattern(pattern_of(v)?),
        "service" => Target::Service(key_of(v)?, v["service"].as_str().ok_or("a service needs its name")?.to_string()),
        "service_group" => Target::ServiceGroup(id_of(v)?),
        other => return Err(format!("on cannot be {other:?}")),
    })
}

fn key_of(v: &Value) -> Result<DeviceKey, String> {
    v["key"].as_str().and_then(parse_device_id).ok_or_else(|| "a device is named by its key (64 hex)".to_string())
}

fn id_of(v: &Value) -> Result<GroupId, String> {
    v["id"].as_str().and_then(parse_group_id).ok_or_else(|| "a group is named by its id (32 hex)".to_string())
}

fn pattern_of(v: &Value) -> Result<String, String> {
    let p = v["name"].as_str().unwrap_or_default();
    if !tunlion_objects::pattern_ok(p) {
        return Err(format!("{p:?} is not a pattern: letters, digits, - _ . and *"));
    }
    Ok(p.to_string())
}

/// A verb as `grant` takes it (`files`, `folders`, `shell`, `connect`,
/// `route:<cidr>`).
pub fn grant_verb_of(s: &str) -> Result<GrantVerb, String> {
    let s = s.trim();
    match s {
        "files" => Ok(GrantVerb::Use(Verb::Files)),
        "folders" => Ok(GrantVerb::Use(Verb::Folders)),
        "shell" => Ok(GrantVerb::Use(Verb::Shell)),
        "connect" => Ok(GrantVerb::Connect),
        _ => {
            let cidr = s.strip_prefix("route:").ok_or_else(|| format!("unknown verb {s:?}"))?;
            let (a, n) = cidr.split_once('/').ok_or("a route is route:<ip>/<len>")?;
            let p = Prefix::new(a.parse().map_err(|_| "a route's address")?, n.parse().map_err(|_| "a route's length")?)
                .ok_or("a route prefix with host bits set")?;
            Ok(GrantVerb::Route(p))
        }
    }
}

/// The never verb (`files`, `folders`, `shell`).
pub fn use_verb_of(s: &str) -> Result<Verb, String> {
    match grant_verb_of(s)? {
        GrantVerb::Use(v) => Ok(v),
        _ => Err("a never takes files, folders or shell".into()),
    }
}

fn verb_word(v: Verb) -> &'static str {
    match v {
        Verb::Files => "files",
        Verb::Folders => "folders",
        Verb::Shell => "shell",
    }
}

/// A rule's kinds must agree (typed groups): a service or a group of
/// services takes only connect, connect is only to services, a never is on
/// devices. `None` when they agree.
pub fn kind_refusal(verb: &GrantVerb, on: &Target) -> Option<String> {
    match (verb, on) {
        (GrantVerb::Connect, Target::Service(..) | Target::ServiceGroup(_) | Target::Device(_)) => None,
        (GrantVerb::Connect, _) => Some("connect is to a service, a device, or a group of services".into()),
        (_, Target::ServiceGroup(_)) => Some("a group of services takes only connect".into()),
        (GrantVerb::Use(_), Target::Service(..)) => Some("a service takes connect, not files, folders or shell".into()),
        (GrantVerb::Route(_), t) if !matches!(t, Target::Device(_)) => Some("a route grant is on one device".into()),
        _ => None,
    }
}

/// Device names, sorted.
pub fn names(ds: &BTreeSet<DeviceKey>, l: &Labels) -> Vec<String> {
    let mut v: Vec<String> = ds.iter().map(|d| (l.device)(d)).collect();
    v.sort();
    v
}

pub fn change_json(c: &Change, l: &Labels) -> Value {
    json!({"device": (l.device)(&c.device), "on": (l.device)(&c.on), "verb": c.verb})
}

/// A rule row's `exit`: its verb routes an exit prefix
/// ([`crate::access_gate::is_exit_cidr`]). Every `rules --json` row carries
/// it, so a client never reads it from the verb's text.
pub fn verb_exit(verb: &str) -> bool {
    verb.strip_prefix("route:").is_some_and(crate::access_gate::is_exit_cidr)
}

/// One row of `rules --json`.
pub fn rule_json(r: &RuleRow, signed_by: &str, l: &Labels) -> Value {
    json!({
        "name": hash_id(&r.name),
        "kind": r.kind.word(),
        "who": who_json(&r.who, l),
        "verb": r.verb,
        "exit": verb_exit(&r.verb),
        "on": on_json(&r.on, l),
        "until": r.until,
        "who_matches": names(&r.who_matches, l),
        "on_matches": names(&r.on_matches, l),
        "overridden_by": r.overridden_by.iter().map(hash_id).collect::<Vec<_>>(),
        "sentence": rule_sentence(r.kind, &r.who, &r.verb, &r.on, l),
        "signed_by": signed_by,
        "state": r.state,
    })
}

/// An allowance as `rules --json` lists it, next to the never it opens.
pub fn allowance_json(a: &rules_view::AllowanceRow, signed_by: &str, l: &Labels) -> Value {
    json!({
        "name": hash_id(&a.name),
        "device": (l.device)(&a.device),
        "device_key": device_id(&a.device),
        "subject": (l.device)(&a.subject),
        "subject_key": device_id(&a.subject),
        "verb": verb_word(a.verb),
        "until": a.until,
        "signed_by": signed_by,
    })
}

/// `rules --json` with each never's live allowances beside it (`allowances`:
/// the ones that open a subject and a device it covers, for its verb) and
/// every live allowance at the top level. `rows` are the rule rows already
/// written; `nevers` their [`RuleRow`]s in the same order.
pub fn with_allowances(
    rows: &mut [Value],
    rules: &[RuleRow],
    allowances: &[rules_view::AllowanceRow],
    signed_by: &dyn Fn(&tunlion_objects::PublicKey) -> String,
    l: &Labels,
) -> Vec<Value> {
    for (v, r) in rows.iter_mut().zip(rules) {
        if r.kind != RuleKind::Never {
            continue;
        }
        let open: Vec<Value> = allowances
            .iter()
            .filter(|a| {
                verb_word(a.verb) == r.verb
                    && r.on_matches.contains(&a.device)
                    && (r.who == Grantee::All || r.who_matches.contains(&a.subject))
            })
            .map(|a| allowance_json(a, &signed_by(&a.signer), l))
            .collect();
        v["allowances"] = json!(open);
    }
    allowances.iter().map(|a| allowance_json(a, &signed_by(&a.signer), l)).collect()
}

/// The names of the rules that name group `g`: by its id, or by a pattern
/// its settled name matches.
pub fn rules_naming(rows: &[RuleRow], g: &GroupId, name: Option<&str>) -> Vec<String> {
    let by_pattern = |p: &str| name.is_some_and(|n| tunlion_access::selector::pattern_matches(p, n));
    rows.iter()
        .filter(|r| {
            r.state != "revoked"
                && (rules_view::names_group(&r.who, &r.on, g)
                    || matches!(&r.who, Grantee::Pattern(p) if by_pattern(p))
                    || matches!(&r.on, Target::Pattern(p) if by_pattern(p)))
        })
        .map(|r| hash_id(&r.name))
        .collect()
}

/// `groups --json`.
pub fn groups_json(
    store: &tunlion_objects::Store,
    me: Option<&DeviceKey>,
    local: &LocalState,
    now: u64,
    l: &Labels,
) -> Value {
    let (groups, default, all) = rules_view::group_rows(store, me, local, now);
    let rules = rules_view::rule_rows(store, me, local, now);
    let mut out: Vec<Value> = groups
        .iter()
        .map(|g| {
            let settled = match &g.label {
                Some(GroupLabel::Named(n)) => Some(n.clone()),
                _ => None,
            };
            let members = if g.kind == "services" {
                let mut v: Vec<String> = g.services.iter().map(|(d, s)| format!("{}/{s}", (l.device)(d))).collect();
                v.sort();
                v
            } else {
                names(&g.members, l)
            };
            let mut v = json!({
                "id": group_id(&g.id),
                "name": settled,
                "kind": g.kind,
                "members": members,
                "rules": rules_naming(&rules, &g.id, settled.as_deref()),
            });
            if let Some(GroupLabel::Disputed(ns)) = &g.label {
                v["names"] = json!(ns);
            }
            v
        })
        .collect();
    out.push(json!({"name": "@default", "kind": "devices", "computed": true, "members": names(&default, l)}));
    out.push(json!({"name": "@all", "kind": "devices", "computed": true, "members": names(&all, l)}));
    // Each device's name with its key: a change request names a device by its key.
    let mut devices: Vec<Value> = all.iter().map(|d| json!({"name": (l.device)(d), "key": device_id(d)})).collect();
    devices.sort_by(|a, b| (a["name"].as_str(), a["key"].as_str()).cmp(&(b["name"].as_str(), b["key"].as_str())));
    json!({ "ok": true, "groups": out, "devices": devices })
}

/// A change's preview: `{ok, gains, loses, sentence}`, and for a rule the
/// devices each side selects now. `None` when nothing here could sign it.
pub fn preview_json(
    store: &tunlion_objects::Store,
    me: Option<&DeviceKey>,
    local: &LocalState,
    now: u64,
    objects: &[Object],
    sentence: &str,
    l: &Labels,
) -> Option<Value> {
    let (gains, loses) = rules_view::preview(store, me, local, now, objects)?;
    let mut v = json!({
        "ok": true,
        "gains": gains.iter().map(|c| change_json(c, l)).collect::<Vec<_>>(),
        "loses": loses.iter().map(|c| change_json(c, l)).collect::<Vec<_>>(),
        "sentence": sentence,
    });
    let reach = objects.iter().find_map(|o| match o {
        Object::Grant(g) => Some((g.from.clone(), g.target.clone())),
        Object::Never { who, on, .. } => Some((who.clone(), on.clone())),
        _ => None,
    });
    if let Some((who, on)) = reach {
        let (b, enow) = crate::access_store::bridge_with(store, me, local, now, &[])?;
        let e = b.engine(enow);
        v["who_matches"] = json!(names(&rules_view::who_matches(&e, &who), l));
        v["on_matches"] = json!(names(&rules_view::on_matches(&e, store, &on), l));
    }
    Some(v)
}

/// The records that put `devices` in `group` (a `Tag` each, after `make`,
/// the group's `GroupMake` when this makes it) or take them out (an `Untag`
/// of each tag that holds a device there, and of its join key's
/// membership), with the sentence. `name` is the group's name for it.
#[allow(clippy::too_many_arguments)]
pub fn plan_members(
    store: &tunlion_objects::Store,
    me: Option<&DeviceKey>,
    local: &LocalState,
    now: u64,
    group: GroupId,
    name: &str,
    make: Option<Object>,
    add: bool,
    devices: &[DeviceKey],
    nonce: &mut dyn FnMut() -> [u8; 16],
    l: &Labels,
) -> Result<(Vec<Object>, String), String> {
    let current = rules_view::device_groups(store, me, local, now);
    let mut objects: Vec<Object> = make.into_iter().collect();
    let mut keys: Vec<DeviceKey> = Vec::new();
    for k in devices {
        if keys.contains(k) {
            continue;
        }
        let inside = current.get(k).is_some_and(|g| g.contains(&group));
        if add {
            if inside {
                return Err(format!("{} is already in {name}", (l.device)(k)));
            }
            objects.push(Object::Tag { device: *k, group, nonce: nonce() });
        } else {
            if !inside {
                return Err(format!("{} is not in {name}", (l.device)(k)));
            }
            let (tags, key) = rules_view::because(store, me, local, now, k, &group);
            objects.extend(untags(*k, group, &tags, key));
        }
        keys.push(*k);
    }
    let who: Vec<String> = keys.iter().map(|k| (l.device)(k)).collect();
    let verb = match (add, keys.len()) {
        (true, 1) => "joins",
        (true, _) => "join",
        (false, 1) => "leaves",
        (false, _) => "leave",
    };
    Ok((objects, crate::owner_words::shown(&format!("{} {verb} {name}", who.join(", ")))))
}

/// The records that take `device` out of `group`: an `Untag` of each tag
/// that holds it there (by nonce), and of its join key's membership.
fn untags(device: DeviceKey, group: GroupId, tags: &[[u8; 16]], key: bool) -> Vec<Object> {
    let mut out: Vec<Object> = tags.iter().map(|n| Object::Untag { device, group, of: Ends::Tag(*n) }).collect();
    if key {
        out.push(Object::Untag { device, group, of: Ends::Key });
    }
    out
}

/// The rename of `group` to `new`: one `GroupRename` replacing every record
/// that names it now (so it also settles a dispute), with the sentence. A
/// name another group has is refused.
pub fn plan_rename(
    store: &tunlion_objects::Store,
    me: Option<&DeviceKey>,
    local: &LocalState,
    now: u64,
    group: GroupId,
    new: &str,
    l: &Labels,
) -> Result<(Vec<Object>, String), String> {
    let book = rules_view::group_book(store, me, local, now);
    // A deleted group (nothing holds it) keeps its name record, but not the
    // name: it is free to take.
    let held = rules_view::held_groups(store, me, local, now);
    let taken = book.iter().any(|(g, (label, _))| {
        *g != group
            && held.contains(g)
            && match label {
                GroupLabel::Named(n) => n == new,
                GroupLabel::Disputed(ns) => ns.iter().any(|n| n == new),
            }
    });
    if taken {
        return Err(format!("another group is already named {new}: pick a name no group has"));
    }
    let Some((_, heads)) = book.get(&group) else {
        return Err("that group has no name record to rename yet".into());
    };
    let mut prev: Vec<Hash> = heads.clone();
    prev.sort();
    let old = l.group(&group);
    Ok((
        vec![Object::GroupRename { group, prev, name: new.to_string() }],
        crate::owner_words::shown(&format!("{old} is renamed {new}")),
    ))
}

/// Why the group `word` names cannot be deleted, for @default and @all (the
/// sets tunlion computes); None for any other word.
pub fn delete_refusal(word: &str) -> Option<&'static str> {
    matches!(word.trim(), "@default" | "@all").then_some(
        "@default and @all are not groups you made: tunlion computes them (the devices in no group, and every device), so they cannot be deleted",
    )
}

/// The deletion of `group`, named `name`: one change that takes every device
/// a record still puts in it out (a member now, and one whose membership
/// ended but whose tag stands, so enrolling it again does not bring the
/// group back), and revokes every rule that names
/// the group by its id, so nothing holds it after (`rules_view::holds`) and
/// no rule is left naming a group that is gone. The rules are revoked, not
/// kept: the owner sees each one in the sentence and its effect in the
/// preview before one owner proof signs the whole change. A join key still
/// open that admits into it is refused by name (revoking it would also end
/// joins into its other groups); so is a group of services, whose members
/// no record takes out.
pub fn plan_delete(
    store: &tunlion_objects::Store,
    me: Option<&DeviceKey>,
    local: &LocalState,
    now: u64,
    group: GroupId,
    name: &str,
    l: &Labels,
) -> Result<(Vec<Object>, String), String> {
    if !rules_view::service_group_members(store, &group).is_empty() {
        return Err(format!("{name} is a group of services: only a group of devices can be deleted"));
    }
    let h = rules_view::group_holds(store, me, local, now, &group);
    if !h.keys.is_empty() {
        return Err(format!(
            "join key {} still admits new devices into {name}: revoke it first (`tunlion join-key revoke {}`), then delete the group",
            h.keys.join(", "),
            h.keys[0]
        ));
    }
    if h.is_empty() {
        return Err(format!("{name} has no members and no rule names it: there is nothing to delete"));
    }
    let mut objects: Vec<Object> = h.members.iter().flat_map(|(d, s)| untags(*d, group, &s.tags, s.key)).collect();
    objects.extend(h.rules.iter().map(|r| Object::Revoke { grant: r.name }));
    Ok((objects, delete_sentence(name, &h, l)))
}

/// A delete's sentence: who leaves, and each rule revoked in words. Each
/// part is made safe to print on its own (`shown`), and the whole is not
/// cut: the owner confirms every member and every rule it names.
fn delete_sentence(name: &str, h: &rules_view::GroupHolds, l: &Labels) -> String {
    use crate::owner_words::shown;
    // Members now first, then the devices whose membership ended, each by name.
    let mut now_in: Vec<String> = h.members.iter().filter(|(_, s)| s.member).map(|(d, _)| shown(&(l.device)(d))).collect();
    let mut ended: Vec<String> =
        h.members.iter().filter(|(_, s)| !s.member).map(|(d, _)| format!("{} (membership ended)", shown(&(l.device)(d)))).collect();
    now_in.sort();
    ended.sort();
    let who: Vec<String> = now_in.into_iter().chain(ended).collect();
    let members = match who.len() {
        0 => "no device is in it".to_string(),
        1 => format!("{} leaves it", who[0]),
        _ => format!("{} leave it", who.join(", ")),
    };
    let said: Vec<String> = h.rules.iter().map(|r| format!("\"{}\"", shown(&rule_sentence(r.kind, &r.who, &r.verb, &r.on, l)))).collect();
    let rules = match said.len() {
        0 => "no rule names it".to_string(),
        1 => format!("the rule {} is revoked", said[0]),
        n => format!("the {n} rules that name it are revoked: {}", said.join(", ")),
    };
    format!("Delete {}: {members}; {rules}", shown(name))
}

/// A grant's sentence.
pub fn grant_sentence(g: &Grant, l: &Labels) -> String {
    rule_sentence(RuleKind::Grant, &g.from, &crate::owner_words::grant_verb_name(&g.verb), &g.target, l)
}

/// A never's sentence.
pub fn never_sentence(who: &Grantee, verb: Verb, on: &Target, l: &Labels) -> String {
    rule_sentence(RuleKind::Never, who, verb_word(verb), on, l)
}

/// A queued change's name: what `pending confirm <name>`, `pending discard
/// <name>` and a queued row of `rules` call it. The hash of its kind and
/// body (hex, as queued), the same on every listing until it is signed.
pub fn pending_name(kind: &str, body_cbor_hex: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"tunlion/pending/v1\0");
    h.update(kind.as_bytes());
    h.update(b"\0");
    h.update(body_cbor_hex.to_ascii_lowercase().as_bytes());
    hex::encode(h.finalize())
}
