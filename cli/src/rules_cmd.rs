//! `tunlion rules`, `tunlion groups`, `tunlion group <g> add|remove` and the
//! `--preview` of grant, never and group (the groups-and-rules brief, sections
//! 5 and 6). Every device list comes from `filament_peerloop::rules_view`,
//! which asks the engine's one membership function; this module only names
//! and prints.

use std::collections::BTreeSet;

use anyhow::Result;
use filament_peerloop::access_store::{hash_id, now_utc_secs, PersistentAccessStore};
use filament_peerloop::access_contract::Labels;
use filament_peerloop::rules_view::{self, Change, RuleKind, RuleRow};
use serde_json::{json, Value};
use tunlion_objects::{DeviceKey, Grant, Grantee, Hash, Object, PublicKey, Target, Verb};
use tunlion_owner_proof::OwnerVerifier;

use crate::access_target::{label, shown};
use crate::cli_def::OwnerAuthArgs;
use crate::owner_proof::open_initialized_store;
use crate::{bail_usage, ui};

/// Grant or never, for a sentence.
pub(crate) use filament_peerloop::rules_view::RuleKind as Kind;

/// How this command names devices and groups.
fn labels() -> Labels<'static> {
    Labels { device: &label, groups: crate::access_target::group_labels(), own_mesh: crate::access_target::own_mesh() }
}

/// "everyone may open a shell on servers": the contract's sentence.
pub(crate) fn rule_sentence(kind: Kind, who: &Grantee, verb: &str, on: &Target) -> String {
    filament_peerloop::access_contract::rule_sentence(kind, who, verb, on, &labels())
}

pub(crate) fn grant_sentence(g: &Grant) -> String {
    filament_peerloop::access_contract::grant_sentence(g, &labels())
}

pub(crate) fn who_json(g: &Grantee) -> Value {
    filament_peerloop::access_contract::who_json(g, &labels())
}

pub(crate) fn on_json(t: &Target) -> Value {
    filament_peerloop::access_contract::on_json(t, &labels())
}

/// Device names, sorted.
fn names(ds: &BTreeSet<DeviceKey>) -> Vec<String> {
    let mut v: Vec<String> = ds.iter().map(label).collect();
    v.sort();
    v
}

fn change_json(c: &Change) -> Value {
    json!({"device": label(&c.device), "on": label(&c.on), "verb": c.verb})
}

/// Who signed a rule, by name: a device's name, the device holding the
/// credential, or the credential's label.
fn signed_by(ps: &PersistentAccessStore, pk: &PublicKey) -> String {
    if let Some(d) = pk.device_key() {
        if ps.store().iter().all(|(_, s)| !matches!(&s.object, Object::Genesis { cred } | Object::CredAdd { cred } if cred.key == *pk)) {
            return label(&d);
        }
    }
    ps.store()
        .iter()
        .find_map(|(_, s)| match &s.object {
            Object::Genesis { cred } | Object::CredAdd { cred } if cred.key == *pk => {
                Some(cred.held_on.as_ref().map(label).unwrap_or_else(|| shown(&cred.label)))
            }
            _ => None,
        })
        .unwrap_or_else(|| filament_peerloop::access_store::cred_id(pk)[..12].to_string())
}

/// The preview of signing `objects`: who gains and loses what, as text or
/// the contract's JSON, and the selected devices of a rule.
pub(crate) fn print_preview(ps: &PersistentAccessStore, me: &DeviceKey, objects: &[Object], sentence: &str, json_out: bool) -> Result<()> {
    let now = now_utc_secs();
    let Some((gains, loses)) = rules_view::preview(ps.store(), Some(me), ps.local_state(), now, objects) else {
        return Err(crate::exit_codes::err(
            crate::exit_codes::ExitKind::Denied,
            "no owner credential counts here, so nothing could sign this and there is no effect to show",
        ));
    };
    let reach = objects.iter().find_map(|o| match o {
        Object::Grant(g) => Some((g.from.clone(), g.target.clone())),
        Object::Never { who, on, .. } => Some((who.clone(), on.clone())),
        _ => None,
    });
    let matches = reach.and_then(|(who, on)| {
        let (b, now) = filament_peerloop::access_store::bridge_with(ps.store(), Some(me), ps.local_state(), now, &[])?;
        let e = b.engine(now);
        Some((rules_view::who_matches(&e, &who), rules_view::on_matches(&e, ps.store(), &on)))
    });
    if json_out {
        let mut v = json!({
            "ok": true,
            "gains": gains.iter().map(change_json).collect::<Vec<_>>(),
            "loses": loses.iter().map(change_json).collect::<Vec<_>>(),
            "sentence": sentence,
        });
        if let Some((w, o)) = &matches {
            v["who_matches"] = json!(names(w));
            v["on_matches"] = json!(names(o));
        }
        ui::json_out(&v);
        return Ok(());
    }
    ui::say(sentence);
    if let Some((w, o)) = &matches {
        ui::say(&format!("  who now:  {}", list_or_none(&names(w))));
        ui::say(&format!("  on now:   {}", list_or_none(&names(o))));
    }
    for (word, rows) in [("gains", &gains), ("loses", &loses)] {
        for c in rows {
            ui::say(&format!("  {} {word} {} on {}", label(&c.device), c.verb, label(&c.on)));
        }
    }
    if gains.is_empty() && loses.is_empty() {
        ui::say("  No access changes.");
    }
    ui::say("  Nothing was signed (--preview).");
    Ok(())
}

fn list_or_none(v: &[String]) -> String {
    if v.is_empty() { "no devices".into() } else { v.join(", ") }
}

/// A queued rule (a grant or never waiting in `pending`) as a row.
fn queued_rows(ps: &PersistentAccessStore, me: &DeviceKey) -> Result<Vec<Value>> {
    let config_dir = crate::settings::config_dir();
    let now = now_utc_secs();
    let Some((b, enow)) = filament_peerloop::access_store::bridge_with(ps.store(), Some(me), ps.local_state(), now, &[]) else {
        return Ok(Vec::new());
    };
    let e = b.engine(enow);
    let mut out = Vec::new();
    for entry in crate::owner_proof::load_pending_entries(&config_dir)? {
        let Ok(item) = crate::owner_proof::decode_pending_entry(&entry) else { continue };
        let (kind, who, verb, on, until) = match &item.object {
            Object::Grant(g) => (Kind::Grant, g.from.clone(), filament_peerloop::owner_words::grant_verb_name(&g.verb), g.target.clone(), g.until),
            Object::Never { who, verb, on } => (Kind::Never, who.clone(), verb_word(*verb).to_string(), on.clone(), None),
            _ => continue,
        };
        out.push(json!({
            "name": crate::owner_proof::pending_name(&entry),
            "kind": if kind == Kind::Grant { "grant" } else { "never" },
            "who": who_json(&who),
            "exit": filament_peerloop::access_contract::verb_exit(&verb),
            "verb": verb,
            "on": on_json(&on),
            "until": until,
            "who_matches": names(&rules_view::who_matches(&e, &who)),
            "on_matches": names(&rules_view::on_matches(&e, ps.store(), &on)),
            "overridden_by": [],
            "sentence": rule_sentence(kind, &who, &verb, &on),
            "signed_by": entry.queued_by_name.clone().map(|n| shown(&n)).unwrap_or_else(|| label(&item.queued_by)),
            "state": "queued",
        }));
    }
    Ok(out)
}

fn verb_word(v: Verb) -> &'static str {
    match v {
        Verb::Files => "files",
        Verb::Folders => "folders",
        Verb::Shell => "shell",
    }
}

fn row_kind(r: &RuleRow) -> Kind {
    match r.kind {
        RuleKind::Grant => Kind::Grant,
        RuleKind::Never => Kind::Never,
    }
}

fn rule_json(ps: &PersistentAccessStore, r: &RuleRow) -> Value {
    filament_peerloop::access_contract::rule_json(r, &signed_by(ps, &r.signer), &labels())
}

/// `tunlion rules [--json]`: every grant and never, with its reach now.
pub(crate) fn rules_cmd(json_out: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    crate::access_target::set_group_labels(ps.store());
    let now = now_utc_secs();
    let rows = rules_view::rule_rows(ps.store(), Some(&me), ps.local_state(), now);
    let queued = queued_rows(&ps, &me)?;
    let allowances = rules_view::live_allowances(ps.store(), Some(&me), ps.local_state(), now);
    if json_out {
        let mut all: Vec<Value> = rows.iter().map(|r| rule_json(&ps, r)).collect();
        let top = filament_peerloop::access_contract::with_allowances(&mut all, &rows, &allowances, &|pk| signed_by(&ps, pk), &labels());
        all.extend(queued);
        // The CLI's clock beside the rows, as the core gives it: clients word ends against it.
        // What a rule form may offer: the checks `grant` and `never` run.
        ui::json_out(&json!({ "ok": true, "now": now, "rules": all, "allowances": top, "forms": crate::access_target::rule_forms() }));
        return Ok(());
    }
    if rows.is_empty() && queued.is_empty() {
        ui::say("No rules.");
        return Ok(());
    }
    for r in &rows {
        let reach = format!("{} -> {}", list_or_none(&names(&r.who_matches)), list_or_none(&names(&r.on_matches)));
        ui::say(&format!(
            "{}  {:<8} {}  ({reach})",
            &hash_id(&r.name)[..12],
            r.state,
            rule_sentence(row_kind(r), &r.who, &r.verb, &r.on)
        ));
        if r.kind == RuleKind::Never {
            for a in allowances.iter().filter(|a| {
                filament_peerloop::owner_words::grant_verb_name(&tunlion_objects::GrantVerb::Use(a.verb)) == r.verb
                    && r.on_matches.contains(&a.device)
                    && (r.who == Grantee::All || r.who_matches.contains(&a.subject))
            }) {
                let until = a.until.map(|u| format!(", ending {}", crate::ask_window::end_text(u))).unwrap_or_default();
                ui::say(&format!(
                    "              allowed anyway for {} on {}{until} ({})",
                    label(&a.subject),
                    label(&a.device),
                    &hash_id(&a.name)[..12]
                ));
            }
        }
        if !r.overridden_by.is_empty() {
            let cut: Vec<String> = r.overridden_by.iter().map(|h| hash_id(h)[..12].to_string()).collect();
            ui::say(&format!("              except where a never cuts it: {}", cut.join(", ")));
        }
    }
    for q in &queued {
        ui::say(&format!(
            "{}  {:<8} {}",
            &q["name"].as_str().unwrap_or_default()[..12],
            "queued",
            q["sentence"].as_str().unwrap_or_default()
        ));
    }
    ui::say("  To end one, revoke it by the name in the first column.");
    Ok(())
}


/// `tunlion groups [--json]`: every group, its kind, its members and the
/// rules that name it, then the computed @default and @all.
pub(crate) fn groups_cmd(json_out: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    crate::access_target::set_group_labels(ps.store());
    let now = now_utc_secs();
    let (groups, default, all) = rules_view::group_rows(ps.store(), Some(&me), ps.local_state(), now);
    let rules = rules_view::rule_rows(ps.store(), Some(&me), ps.local_state(), now);
    let member_names = |g: &rules_view::GroupRow| -> Vec<String> {
        if g.kind == "services" {
            let mut v: Vec<String> = g.services.iter().map(|(d, s)| format!("{}/{s}", label(d))).collect();
            v.sort();
            v
        } else {
            names(&g.members)
        }
    };
    use filament_peerloop::access_store::GroupLabel;
    let settled = |g: &rules_view::GroupRow| match &g.label {
        Some(GroupLabel::Named(n)) => Some(n.clone()),
        _ => None,
    };
    if json_out {
        ui::json_out(&filament_peerloop::access_contract::groups_json(ps.store(), Some(&me), ps.local_state(), now, &labels()));
        return Ok(());
    }
    for g in &groups {
        let kind = if g.kind == "services" { " (services)" } else { "" };
        let n = filament_peerloop::access_contract::rules_naming(&rules, &g.id, settled(g).as_deref()).len();
        let rules_line = match n {
            0 => String::new(),
            1 => "; 1 rule names it".into(),
            n => format!("; {n} rules name it"),
        };
        let name = match &g.label {
            Some(GroupLabel::Named(n)) => shown(n),
            Some(GroupLabel::Disputed(ns)) => format!("{} (name in dispute: rename it to settle)", shown(&ns.join(" / "))),
            None => crate::access_target::group_label(&g.id),
        };
        ui::say(&format!("{name}{kind}: {}{rules_line}", list_or_none(&member_names(g))));
    }
    ui::say(&format!("@default (devices in no group): {}", list_or_none(&names(&default))));
    ui::say(&format!("@all (every member): {}", list_or_none(&names(&all))));
    Ok(())
}

/// `tunlion group <g> add|remove <device>... [--preview]`, `tunlion group
/// <g> rename <new>` and `tunlion group <g> delete`: one owner-proof change.
/// A group is made by its first member; it is named by its id, so a rename
/// changes no rule.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn group_cmd(
    group: String,
    action: String,
    devices: Vec<String>,
    preview: bool,
    auth: OwnerAuthArgs,
    json_out: bool,
    yes: bool,
) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    crate::access_target::set_group_labels(ps.store());
    let words = crate::access_target::Words::of(ps.store());
    let now = now_utc_secs();
    let (objects, sentence) = match action.as_str() {
        "rename" => rename_plan(&ps, &me, &words, &group, &devices, now)?,
        "delete" => delete_plan(&ps, &me, &words, &group, &devices, now)?,
        _ if devices.is_empty() => bail_usage!("{action} takes one or more devices after the word {action}"),
        _ => member_plan(&ps, &me, &words, &group, action == "add", &devices, now)?,
    };
    if preview {
        return print_preview(&ps, &me, &objects, &sentence, json_out);
    }
    let action_word = format!("group {action}");
    let mut say = vec![format!("{sentence}?")];
    // A delete can also give: a pattern never that matched the group's
    // name stops matching its members. Said before the owner signs.
    if action == "delete" {
        if let Some((gains, _)) = rules_view::preview(ps.store(), Some(&me), ps.local_state(), now, &objects) {
            say.extend(gains.iter().map(|c| format!("  {} gains {} on {}", label(&c.device), c.verb, label(&c.on))));
        }
    }
    say.push("  A group change is a mesh change, so it needs owner proof.".into());
    if let Some(signed) = crate::grant_cmd::through_the_ceremony(
        &mut ps,
        objects,
        me,
        &auth,
        json_out,
        yes,
        &action_word,
        &sentence,
        say,
        "  Sign it now?",
    )
    .await?
    {
        if json_out {
            ui::json_out(&json!({ "ok": true, "action": action_word, "summary": sentence, "hash": hash_id(&signed.hash()), "signed_by": "owner proof" }));
        } else {
            ui::say(&format!("{} {sentence} ({}, signed by owner proof)", ui::paint(ui::Tone::Ok, "ok"), crate::owner_sign::short(&signed.hash())));
        }
    }
    Ok(())
}

/// The records that put `devices` in `group` (a `Tag` each, and the group's
/// `GroupMake` when this makes it) or take them out (an `Untag` of each tag
/// that holds it there, and of its join key's membership), with the sentence.
fn member_plan(
    ps: &PersistentAccessStore,
    me: &DeviceKey,
    words: &crate::access_target::Words,
    group: &str,
    add: bool,
    devices: &[String],
    now: u64,
) -> Result<(Vec<Object>, String)> {
    if let Some(why) = crate::access_target::star_refusal(devices, words.is_file, |w| crate::grant_cmd::known_word(ps.store(), w)) {
        bail_usage!("{why}");
    }
    let gid = if add {
        words.group_or_new(group)?
    } else {
        match filament_peerloop::access_store::parse_group_id(group) {
            Some(id) => id,
            None => match words.device_groups.get(&crate::access_target::group_name(group)?).map(Vec::as_slice) {
                Some([one]) => *one,
                Some([_, _, ..]) => {
                    bail_usage!("two or more groups are named {}: name one as group:<id> (`tunlion groups`)", shown(group))
                }
                _ => bail_usage!("no group named {} here (`tunlion groups` lists them)", shown(group)),
            },
        }
    };
    let make = words.makes.take().into_iter().next();
    let gname = match &make {
        Some(Object::GroupMake { name, .. }) => name.clone(),
        _ => crate::access_target::group_label(&gid),
    };
    let mut keys = Vec::new();
    for d in devices {
        keys.push(crate::access_target::resolve_device(d, ps.store())?);
    }
    filament_peerloop::access_contract::plan_members(
        ps.store(),
        Some(me),
        ps.local_state(),
        now,
        gid,
        &gname,
        make,
        add,
        &keys,
        &mut crate::access_target::new_nonce,
        &labels(),
    )
    .map_err(|e| crate::exit_codes::err(crate::exit_codes::ExitKind::Usage, e))
}

/// The rename of `group` to the one new name in `args`: one `GroupRename`
/// replacing every record that names it now (so it also settles a
/// dispute), with the sentence.
fn rename_plan(
    ps: &PersistentAccessStore,
    me: &DeviceKey,
    words: &crate::access_target::Words,
    group: &str,
    args: &[String],
    now: u64,
) -> Result<(Vec<Object>, String)> {
    let [new] = args else { bail_usage!("rename takes one new name after the word rename") };
    let new = crate::access_target::group_name(new)?;
    let gid = named_group(words, group)?;
    filament_peerloop::access_contract::plan_rename(ps.store(), Some(me), ps.local_state(), now, gid, &new, &labels())
        .map_err(|e| crate::exit_codes::err(crate::exit_codes::ExitKind::Usage, e))
}

/// The group `group` names, of devices or of services: its id, or the one
/// group with that name here.
fn named_group(words: &crate::access_target::Words, group: &str) -> Result<tunlion_objects::GroupId> {
    Ok(match filament_peerloop::access_store::parse_group_id(group) {
        Some(id) => id,
        None => match words.device_groups.get(group).or_else(|| words.service_groups.get(group)).map(Vec::as_slice) {
            Some([one]) => *one,
            Some([_, _, ..]) => bail_usage!("two or more groups are named {}: name one as group:<id> (`tunlion groups`)", shown(group)),
            _ => bail_usage!("no group named {} here (`tunlion groups` lists them)", shown(group)),
        },
    })
}

/// The deletion of `group` (no devices after the word delete): every
/// member out and every rule that names it revoked, in one change
/// (`access_contract::plan_delete`). @default and @all are refused.
fn delete_plan(
    ps: &PersistentAccessStore,
    me: &DeviceKey,
    words: &crate::access_target::Words,
    group: &str,
    args: &[String],
    now: u64,
) -> Result<(Vec<Object>, String)> {
    if let Some(why) = filament_peerloop::access_contract::delete_refusal(group) {
        bail_usage!("{why}");
    }
    if !args.is_empty() {
        bail_usage!("delete takes no devices: it takes every member out of the group");
    }
    let gid = named_group(words, group)?;
    let name = crate::access_target::group_label(&gid);
    filament_peerloop::access_contract::plan_delete(ps.store(), Some(me), ps.local_state(), now, gid, &name, &labels())
        .map_err(|e| crate::exit_codes::err(crate::exit_codes::ExitKind::Usage, e))
}

/// The held never `name` (its name, or at least its first 6 characters)
/// names, with its sentence, for `revoke`. `None` when no never has that
/// name. A revoked never is refused.
pub(crate) fn find_never(ps: &PersistentAccessStore, me: &DeviceKey, name: &str) -> Result<Option<(Hash, String)>> {
    let want = name.trim().to_ascii_lowercase();
    if want.len() < 6 {
        return Ok(None);
    }
    let rows = rules_view::rule_rows(ps.store(), Some(me), ps.local_state(), now_utc_secs());
    let hits: Vec<&RuleRow> =
        rows.iter().filter(|r| r.kind == RuleKind::Never && hash_id(&r.name).starts_with(&want)).collect();
    match hits.as_slice() {
        [] => Ok(None),
        [one] if one.state == "revoked" => Err(crate::exit_codes::err(
            crate::exit_codes::ExitKind::Denied,
            format!("that never ({}) is already revoked", &hash_id(&one.name)[..12]),
        )),
        [one] => Ok(Some((one.name, rule_sentence(Kind::Never, &one.who, &one.verb, &one.on)))),
        many => bail_usage!("{want} names {} rules: give more of the name", many.len()),
    }
}

/// The live allowance `name` (or at least its first 6 characters) names,
/// with its sentence, for `revoke` ("End now"). `None` when none has that
/// name.
pub(crate) fn find_allowance(ps: &PersistentAccessStore, me: &DeviceKey, name: &str) -> Result<Option<(Hash, String)>> {
    let want = name.trim().to_ascii_lowercase();
    if want.len() < 6 {
        return Ok(None);
    }
    let rows = rules_view::live_allowances(ps.store(), Some(me), ps.local_state(), now_utc_secs());
    let hits: Vec<&rules_view::AllowanceRow> = rows.iter().filter(|a| hash_id(&a.name).starts_with(&want)).collect();
    match hits.as_slice() {
        [] => Ok(None),
        [a] => Ok(Some((
            a.name,
            shown(&format!(
                "{} allowed anyway to {} {}",
                label(&a.subject),
                filament_peerloop::owner_words::verb_words(&a.verb),
                label(&a.device)
            )),
        ))),
        many => bail_usage!("{want} names {} allowances: give more of the name", many.len()),
    }
}

/// The rule that refused `verb` on `target` to `subject`, by name, for a
/// refusal's `error.rule` (a never that names both); `None` when no rule
/// refused it (for want of a grant).
pub(crate) fn refusing_rule(ps: &PersistentAccessStore, me: &DeviceKey, target: &DeviceKey, subject: &DeviceKey, verb: Verb) -> Option<String> {
    rules_view::refusing_rules(ps.store(), Some(me), ps.local_state(), now_utc_secs(), target, subject, verb)
        .first()
        .map(hash_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use filament_peerloop::access_store::{decide, device_id};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tunlion_access::{Ask, Verb as AVerb};
    use tunlion_objects::{CredKind, Credential, GrantVerb, Signed};
    use tunlion_owner_proof::phrase::RecoveryPhrase;

    const NOW: u64 = 1_800_000_000;

    fn key(seed: u8) -> DeviceKey {
        let kp = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        kp.public_key().as_ref().try_into().unwrap()
    }

    /// A mesh of the brief's examples: mac and pixel (laptops), dovm and
    /// build-1 (servers), guest-ipad (guests), web-1 and web-2 (by name
    /// only), pop-os in no group.
    struct Mesh {
        ps: PersistentAccessStore,
        sign: Box<dyn Fn(Object) -> Signed>,
        dev: std::collections::BTreeMap<&'static str, DeviceKey>,
        dir: std::path::PathBuf,
    }

    fn mesh(tag: &str) -> Mesh {
        let dir = std::env::temp_dir().join(format!("tl-rules-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let ppk = sk.public_key();
        let sign: Box<dyn Fn(Object) -> Signed> = Box::new(move |o| Signed::sign(o, ppk.clone(), |m| sk.sign(m).to_vec()));
        let ppk = phrase.signing_key().public_key();
        let mut ps = PersistentAccessStore::open(&dir).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&ppk)).unwrap();
        ps.insert_signed(&sign(Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: ppk, label: "phrase".into(), held_on: None } })).unwrap();
        ps.insert_signed(&sign(Object::Mesh { window: 86_400, until: None })).unwrap();
        let names = ["mac", "pixel", "dovm", "build-1", "guest-ipad", "web-1", "web-2", "pop-os"];
        let mut dev = std::collections::BTreeMap::new();
        for (i, n) in names.iter().enumerate() {
            let k = key(10 + i as u8);
            ps.insert_signed(&sign(Object::Enrol { device: k, until: None, name: Some(n.to_string()) })).unwrap();
            dev.insert(*n, k);
        }
        for (d, g) in [("mac", "laptops"), ("pixel", "laptops"), ("dovm", "servers"), ("build-1", "servers"), ("guest-ipad", "guests")] {
            ps.insert_signed(&sign(Object::Tag { device: dev[d], group: gid(g), nonce: nonce(d, g) })).unwrap();
        }
        for g in ["laptops", "servers", "guests"] {
            ps.insert_signed(&sign(Object::GroupMake { group: gid(g), name: g.into() })).unwrap();
        }
        ps.record_heard(NOW).unwrap();
        crate::access_target::set_group_labels(ps.store());
        Mesh { ps, sign, dev, dir }
    }

    fn gid(name: &str) -> tunlion_objects::GroupId {
        tunlion_objects::test_group(name)
    }

    /// The nonce of the tag that put device `d` in group `g` in [`mesh`].
    fn nonce(d: &str, g: &str) -> [u8; 16] {
        tunlion_objects::test_group(&format!("{d}/{g}"))
    }

    impl Mesh {
        fn add(&mut self, o: Object) -> Hash {
            let s = (self.sign)(o);
            self.ps.insert_signed(&s).unwrap();
            s.hash()
        }
        fn may(&self, s: &str, verb: AVerb, t: &str) -> bool {
            decide(self.ps.store(), &self.dev[t], self.ps.local_state(), &self.dev[s], &Ask::Use(verb), NOW).0
        }
        fn set(&self, names: &[&str]) -> BTreeSet<DeviceKey> {
            names.iter().map(|n| self.dev[n]).collect()
        }
    }

    impl Drop for Mesh {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// The three example rules of section 3 do what their sentences say, and
    /// `rules` shows each with its reach now and the never that cuts a grant.
    #[test]
    fn the_example_rules_do_what_their_sentences_say() {
        let _cfg = crate::tests::scratch_config_dir("rules-examples");
        let mut m = mesh("examples");
        let all = m.add(Object::Grant(Grant { from: Grantee::All, verb: GrantVerb::Use(Verb::Shell), target: Target::Group(tunlion_objects::test_group("servers")), until: None, intro: None, accounts: None }));
        let never = m.add(Object::Never { who: Grantee::Group(tunlion_objects::test_group("guests")), verb: Verb::Shell, on: Target::Group(tunlion_objects::test_group("servers")) });
        let files = m.add(Object::Grant(Grant { from: Grantee::Group(tunlion_objects::test_group("laptops")), verb: GrantVerb::Use(Verb::Files), target: Target::Default, until: None, intro: None, accounts: None }));
        // everyone may open a shell on servers, except guests (never)
        assert!(m.may("pop-os", AVerb::Shell, "dovm") && m.may("mac", AVerb::Shell, "build-1"));
        assert!(!m.may("guest-ipad", AVerb::Shell, "dovm"), "the never wins over the grant");
        assert!(!m.may("pop-os", AVerb::Shell, "mac"), "mac is not a server");
        // laptops may send files to @default (pop-os, web-1, web-2: in no group)
        assert!(m.may("mac", AVerb::Files, "pop-os") && m.may("pixel", AVerb::Files, "web-1"));
        assert!(!m.may("dovm", AVerb::Folders, "pop-os"));
        let rows = rules_view::rule_rows(m.ps.store(), None, m.ps.local_state(), NOW);
        let row = |h: Hash| rows.iter().find(|r| r.name == h).unwrap();
        assert_eq!(row(all).on_matches, m.set(&["dovm", "build-1"]));
        assert_eq!(row(all).who_matches.len(), 8, "@all is every live member");
        assert_eq!(row(all).overridden_by, vec![never], "the never that cuts it now");
        assert_eq!(row(never).who_matches, m.set(&["guest-ipad"]));
        assert_eq!(row(files).on_matches, m.set(&["pop-os", "web-1", "web-2"]));
        assert_eq!(rule_sentence(Kind::Grant, &row(all).who, &row(all).verb, &row(all).on), "everyone may open a shell on servers");
        assert_eq!(rule_sentence(Kind::Never, &row(never).who, &row(never).verb, &row(never).on), "guests never open a shell on servers");
        assert_eq!(rule_sentence(Kind::Grant, &row(files).who, &row(files).verb, &row(files).on), "laptops may send files to @default");
        // The JSON row is the contract's shape.
        let v = rule_json(&m.ps, row(all));
        for k in ["name", "kind", "who", "verb", "on", "until", "who_matches", "on_matches", "overridden_by", "sentence", "signed_by", "state"] {
            assert!(v.get(k).is_some(), "{k} missing from {v}");
        }
        assert_eq!(v["who"], json!({"type": "all"}));
        assert_eq!(v["on"], json!({"type": "group", "name": "servers", "id": filament_peerloop::access_store::group_id(&gid("servers"))}));
        assert_eq!(v["state"], "counts");
        assert_eq!(v["overridden_by"], json!([hash_id(&never)]));
    }

    /// A pattern matches device names and group names, now and later: a group
    /// made after the rule whose name matches is covered.
    #[test]
    fn a_pattern_covers_names_and_groups_made_later() {
        let _cfg = crate::tests::scratch_config_dir("rules-pattern");
        let mut m = mesh("pattern");
        m.add(Object::Grant(Grant { from: Grantee::Pattern("web-*".into()), verb: GrantVerb::Use(Verb::Files), target: Target::Default, until: None, intro: None, accounts: None }));
        assert!(m.may("web-1", AVerb::Files, "pop-os"), "by device name");
        assert!(!m.may("mac", AVerb::Files, "pop-os"));
        m.add(Object::GroupMake { group: gid("wa"), name: "web-admins".into() });
        m.add(Object::Tag { device: m.dev["mac"], group: gid("wa"), nonce: nonce("mac", "wa") });
        assert!(m.may("mac", AVerb::Files, "pop-os"), "a group made later whose name matches");
    }

    /// Moving a device: a removal takes it out of the group's rules, and a
    /// group change previews the accesses it gives and takes.
    #[test]
    fn a_group_change_moves_access_and_previews_it() {
        let _cfg = crate::tests::scratch_config_dir("rules-move");
        let mut m = mesh("move");
        m.add(Object::Grant(Grant { from: Grantee::All, verb: GrantVerb::Use(Verb::Shell), target: Target::Group(tunlion_objects::test_group("servers")), until: None, intro: None, accounts: None }));
        let out = Object::Untag { device: m.dev["build-1"], group: gid("servers"), of: tunlion_objects::Ends::Tag(nonce("build-1", "servers")) };
        let (gains, loses) = rules_view::preview(m.ps.store(), None, m.ps.local_state(), NOW, std::slice::from_ref(&out)).unwrap();
        assert!(gains.is_empty());
        assert!(loses.iter().any(|c| c.on == m.dev["build-1"] && c.device == m.dev["mac"] && c.verb == "shell"), "{loses:?}");
        assert!(loses.iter().all(|c| c.on == m.dev["build-1"] || c.device == m.dev["build-1"]), "only pairs it is in");
        assert!(m.may("mac", AVerb::Shell, "build-1"));
        m.add(out);
        assert!(!m.may("mac", AVerb::Shell, "build-1"), "out of servers, out of the rule");
        let (groups, default, all) = rules_view::group_rows(m.ps.store(), None, m.ps.local_state(), NOW);
        assert_eq!(groups.iter().find(|g| g.id == gid("servers")).unwrap().members, m.set(&["dovm"]));
        assert!(default.contains(&m.dev["build-1"]), "in no group now: in @default");
        assert_eq!(all.len(), 8);
        // A grant's preview names who gains, and changes nothing.
        let g = Object::Grant(Grant { from: Grantee::Group(tunlion_objects::test_group("laptops")), verb: GrantVerb::Use(Verb::Folders), target: Target::Device(m.dev["dovm"]), until: None, intro: None, accounts: None });
        let (gains, loses) = rules_view::preview(m.ps.store(), None, m.ps.local_state(), NOW, &[g]).unwrap();
        assert_eq!(gains.iter().map(|c| c.device).collect::<BTreeSet<_>>(), m.set(&["mac", "pixel"]));
        assert!(loses.is_empty());
        assert!(!m.may("mac", AVerb::Folders, "dovm"), "a preview signs nothing");
    }

    /// `add --for device --group`: one signature enrols the device and puts
    /// it in its groups; with no group it is the Enrol alone (in @default).
    #[test]
    fn a_device_added_with_groups_is_in_them_from_its_enrolment() {
        let _cfg = crate::tests::scratch_config_dir("rules-join-groups");
        let mut m = mesh("join");
        let nas = key(40);
        let enrol = Object::Enrol { device: nas, until: None, name: Some("nas".into()) };
        let alone = crate::pair_cmd::enrol_with_groups(enrol.clone(), vec![], m.dev["mac"]);
        assert_eq!(alone, enrol, "no group: the Enrol alone");
        let records = vec![
            Object::GroupMake { group: gid("home"), name: "home".into() },
            Object::Tag { device: nas, group: gid("home"), nonce: nonce("nas", "home") },
            Object::Tag { device: nas, group: gid("servers"), nonce: nonce("nas", "servers") },
        ];
        let both = crate::pair_cmd::enrol_with_groups(enrol, records, m.dev["mac"]);
        assert!(matches!(&both, Object::Batch { items } if items.len() == 4), "{both:?}");
        m.add(both);
        let groups = rules_view::device_groups(m.ps.store(), None, m.ps.local_state(), NOW);
        assert_eq!(groups[&nas], [gid("home"), gid("servers")].into());
        let (_, default, _) = rules_view::group_rows(m.ps.store(), None, m.ps.local_state(), NOW);
        assert!(!default.contains(&nas));
    }

    /// One queued change is named by its kind and body, the same in every
    /// listing, and found by its name or its first characters.
    #[test]
    fn one_queued_change_is_named_and_found() {
        use crate::owner_proof::{build_pending_entry, find_pending, pending_name};
        let me = key(1);
        let a = build_pending_entry(&Object::Tag { device: key(2), group: gid("servers"), nonce: [5; 16] }, me, None).unwrap();
        let b = build_pending_entry(&Object::Untag { device: key(2), group: gid("servers"), of: tunlion_objects::Ends::Tag([5; 16]) }, me, None).unwrap();
        assert_ne!(pending_name(&a), pending_name(&b));
        assert_eq!(pending_name(&a), pending_name(&a.clone()));
        let entries = vec![a.clone(), b.clone()];
        assert_eq!(find_pending(&entries, &pending_name(&b)).unwrap(), 1);
        assert_eq!(find_pending(&entries, &pending_name(&a)[..8]).unwrap(), 0);
        assert!(find_pending(&entries, "abc").is_err(), "too short");
        assert!(find_pending(&entries, "ffffffffff").is_err(), "no such change");
    }

    /// A refusal by a never names that never end to end: the target's
    /// verdict, the frame it sends, the initiator's error, and the JSON
    /// envelope's `error.rule`. A refusal for want of a grant names none.
    #[test]
    fn a_refusal_names_the_never_that_refused_it() {
        let _cfg = crate::tests::scratch_config_dir("rules-refusal");
        let mut m = mesh("refusal");
        m.add(Object::Grant(Grant { from: Grantee::All, verb: GrantVerb::Use(Verb::Shell), target: Target::Group(tunlion_objects::test_group("servers")), until: None, intro: None, accounts: None }));
        let never = m.add(Object::Never { who: Grantee::Group(tunlion_objects::test_group("guests")), verb: Verb::Shell, on: Target::Group(tunlion_objects::test_group("servers")) });
        let ask = Ask::Use(AVerb::Shell);
        let v = filament_peerloop::access_gate::decide_in(m.ps.store(), m.ps.local_state(), &m.dev["dovm"], &m.dev["guest-ipad"], &ask, NOW);
        assert!(!v.allowed);
        assert_eq!(v.rule, Some(never), "the verdict names the never");
        let frame = filament_peerloop::refusal::Refusal::from_verdict(v, "shell", None).close_frame(3);
        assert_eq!(frame["rule"], json!(hash_id(&never)));
        let refused = filament_peerloop::refusal::Refused::from_close(&frame).unwrap();
        assert_eq!(refused.rule.as_deref(), Some(hash_id(&never).as_str()));
        let e = crate::access_ask::refused_from("shell", &crate::device_names::DeviceAddr::new("dovm"), &refused);
        let env = crate::exit_codes::json_error(crate::exit_codes::ExitKind::Denied, &e.to_string(), None);
        assert_eq!(env["error"]["rule"], json!(hash_id(&never)), "{env}");
        // No grant, no never: the verdict names no rule.
        let v = filament_peerloop::access_gate::decide_in(m.ps.store(), m.ps.local_state(), &m.dev["mac"], &m.dev["pop-os"], &ask, NOW);
        assert!(!v.allowed);
        assert_eq!(v.rule, None);
    }

    /// A rename keeps every rule's meaning: rules name the group by its id.
    /// A pattern follows the name as it is now. Two renames of the same name
    /// leave it in dispute, and a rename of both settles it; no clock decides.
    #[test]
    fn a_rename_keeps_every_rule_and_a_dispute_waits_for_a_rename() {
        use filament_peerloop::access_store::GroupLabel;
        let _cfg = crate::tests::scratch_config_dir("rules-rename");
        let mut m = mesh("rename");
        m.add(Object::Grant(Grant { from: Grantee::Group(gid("laptops")), verb: GrantVerb::Use(Verb::Folders), target: Target::Group(gid("servers")), until: None, intro: None, accounts: None }));
        m.add(Object::Grant(Grant { from: Grantee::Pattern("serv*".into()), verb: GrantVerb::Use(Verb::Files), target: Target::Device(m.dev["mac"]), until: None, intro: None, accounts: None }));
        assert!(m.may("mac", AVerb::Folders, "dovm") && m.may("dovm", AVerb::Files, "mac"));
        let words = crate::access_target::Words::of(m.ps.store());
        let (objs, sentence) = rename_plan(&m.ps, &m.dev["mac"], &words, "servers", &["hosts".into()], NOW).unwrap();
        assert_eq!(sentence, "servers is renamed hosts");
        // Its preview: the pattern no longer reaches dovm and build-1; no rule
        // naming the group changes.
        let (gains, loses) = rules_view::preview(m.ps.store(), None, m.ps.local_state(), NOW, &objs).unwrap();
        assert!(gains.is_empty(), "{gains:?}");
        assert!(loses.iter().all(|c| c.verb == "files" && c.on == m.dev["mac"]), "{loses:?}");
        assert_eq!(loses.iter().map(|c| c.device).collect::<BTreeSet<_>>(), m.set(&["dovm", "build-1"]));
        for o in objs {
            m.add(o);
        }
        assert!(m.may("mac", AVerb::Folders, "dovm"), "the rule naming the group still reaches it");
        assert!(!m.may("dovm", AVerb::Files, "mac"), "the pattern follows the name now");
        let book = rules_view::group_book(m.ps.store(), None, m.ps.local_state(), NOW);
        assert_eq!(book[&gid("servers")].0, GroupLabel::Named("hosts".into()));
        // Two renames of the same record: a dispute, whatever order they arrived in.
        let prev = book[&gid("servers")].1.clone();
        m.add(Object::GroupRename { group: gid("servers"), prev: prev.clone(), name: "beta".into() });
        m.add(Object::GroupRename { group: gid("servers"), prev, name: "alpha".into() });
        let book = rules_view::group_book(m.ps.store(), None, m.ps.local_state(), NOW);
        assert_eq!(book[&gid("servers")].0, GroupLabel::Disputed(vec!["alpha".into(), "beta".into()]));
        assert!(m.may("mac", AVerb::Folders, "dovm"), "a dispute changes no rule");
        crate::access_target::set_group_labels(m.ps.store());
        let words = crate::access_target::Words::of(m.ps.store());
        let (objs, _) = rename_plan(&m.ps, &m.dev["mac"], &words, "alpha", &["hosts".into()], NOW).unwrap();
        assert!(matches!(&objs[..], [Object::GroupRename { prev, .. }] if prev.len() == 2), "it replaces both");
        for o in objs {
            m.add(o);
        }
        let book = rules_view::group_book(m.ps.store(), None, m.ps.local_state(), NOW);
        assert_eq!(book[&gid("servers")].0, GroupLabel::Named("hosts".into()), "settled");
        // A name another group has is refused.
        let words = crate::access_target::Words::of(m.ps.store());
        assert!(rename_plan(&m.ps, &m.dev["mac"], &words, "hosts", &["laptops".into()], NOW).is_err());
    }

    /// Removing a device ends exactly the tags that hold it there; a tag
    /// added at the same time by another device stays (no clock decides).
    #[test]
    fn a_removal_ends_the_tags_it_names_and_no_other() {
        let _cfg = crate::tests::scratch_config_dir("rules-untag");
        let m = mesh("untag");
        let words = crate::access_target::Words::of(m.ps.store());
        let (objs, sentence) = member_plan(&m.ps, &m.dev["mac"], &words, "servers", false, &[device_id(&m.dev["dovm"])], NOW).unwrap();
        assert!(sentence.ends_with("leaves servers"), "{sentence}");
        assert_eq!(objs, vec![Object::Untag { device: m.dev["dovm"], group: gid("servers"), of: tunlion_objects::Ends::Tag(nonce("dovm", "servers")) }]);
        let mut m = m;
        m.add(Object::Tag { device: m.dev["dovm"], group: gid("servers"), nonce: [9; 16] });
        for o in objs {
            m.add(o);
        }
        let groups = rules_view::device_groups(m.ps.store(), None, m.ps.local_state(), NOW);
        assert!(groups[&m.dev["dovm"]].contains(&gid("servers")), "the concurrent tag stands");
    }

    /// A never on @all is the safe direction: it covers every principal a
    /// grant could admit, so a paired outsider's own grant is cut too, and
    /// the rule says so.
    #[test]
    fn a_never_on_all_cuts_a_paired_outsiders_grant() {
        let _cfg = crate::tests::scratch_config_dir("rules-never-all");
        let mut m = mesh("never-all");
        let dovm_kp = Ed25519KeyPair::from_seed_unchecked(&[12; 32]).unwrap();
        assert_eq!(dovm_kp.public_key().as_ref(), &m.dev["dovm"][..]);
        let by_dovm = |o: Object| Signed::sign(o, tunlion_objects::PublicKey::ed25519(m.dev["dovm"]), |b| dovm_kp.sign(b).as_ref().to_vec());
        let ana = key(60);
        let pair = by_dovm(Object::Pair { subject: ana, until: None, introduced_by: None });
        m.ps.insert_signed(&pair).unwrap();
        let g = Grant { from: Grantee::Device(ana), verb: GrantVerb::Use(Verb::Shell), target: Target::Device(m.dev["dovm"]), until: None, intro: Some(pair.hash()), accounts: None };
        m.ps.insert_signed(&by_dovm(Object::Grant(g))).unwrap();
        let shell = |m: &Mesh| decide(m.ps.store(), &m.dev["dovm"], m.ps.local_state(), &ana, &Ask::Use(AVerb::Shell), NOW).0;
        assert!(shell(&m), "the pairing's own grant lets ana in");
        let never = m.add(Object::Never { who: Grantee::All, verb: Verb::Shell, on: Target::Group(gid("servers")) });
        assert!(!shell(&m), "a never on @all cuts the paired outsider too");
        let rows = rules_view::rule_rows(m.ps.store(), None, m.ps.local_state(), NOW);
        let row = rows.iter().find(|r| r.name == never).unwrap();
        assert_eq!(rule_sentence(Kind::Never, &row.who, &row.verb, &row.on), "everyone, including paired people, never opens a shell on servers");
        let outsider_grant = rows.iter().find(|r| r.kind == RuleKind::Grant && r.who == Grantee::Device(ana)).unwrap();
        assert_eq!(outsider_grant.overridden_by, vec![never], "the grant it cuts names it");
    }

    /// A never on selectors is ended by an owner-proof revoke, never by a
    /// device's.
    #[test]
    fn a_never_ends_with_an_owner_revoke_only() {
        let _cfg = crate::tests::scratch_config_dir("rules-revoke");
        let mut m = mesh("revoke");
        m.add(Object::Grant(Grant { from: Grantee::All, verb: GrantVerb::Use(Verb::Shell), target: Target::Group(tunlion_objects::test_group("servers")), until: None, intro: None, accounts: None }));
        let never = m.add(Object::Never { who: Grantee::Group(tunlion_objects::test_group("guests")), verb: Verb::Shell, on: Target::Group(tunlion_objects::test_group("servers")) });
        assert!(!m.may("guest-ipad", AVerb::Shell, "dovm"));
        m.add(Object::Revoke { grant: never });
        assert!(m.may("guest-ipad", AVerb::Shell, "dovm"), "revoked with owner proof");
        let rows = rules_view::rule_rows(m.ps.store(), None, m.ps.local_state(), NOW);
        assert_eq!(rows.iter().find(|r| r.name == never).unwrap().state, "revoked");
    }

    /// `group servers delete`: one change takes every member out and revokes
    /// every rule that names the group by its id (a pattern is no name of
    /// it, and a rule on another group stays). The preview shows who loses
    /// what; after it nothing holds the group, so `groups` no longer lists
    /// it, and a second delete has nothing to do.
    #[test]
    fn a_delete_takes_every_member_out_and_revokes_the_rules_naming_it() {
        let _cfg = crate::tests::scratch_config_dir("rules-delete");
        let mut m = mesh("delete");
        let shell = m.add(Object::Grant(Grant { from: Grantee::All, verb: GrantVerb::Use(Verb::Shell), target: Target::Group(gid("servers")), until: None, intro: None, accounts: None }));
        let never = m.add(Object::Never { who: Grantee::Group(gid("guests")), verb: Verb::Shell, on: Target::Group(gid("servers")) });
        let pattern = m.add(Object::Grant(Grant { from: Grantee::Pattern("serv*".into()), verb: GrantVerb::Use(Verb::Files), target: Target::Device(m.dev["mac"]), until: None, intro: None, accounts: None }));
        let folders = m.add(Object::Grant(Grant { from: Grantee::Group(gid("laptops")), verb: GrantVerb::Use(Verb::Folders), target: Target::Device(m.dev["dovm"]), until: None, intro: None, accounts: None }));
        crate::access_target::set_group_labels(m.ps.store());
        let words = crate::access_target::Words::of(m.ps.store());
        let (objs, sentence) = delete_plan(&m.ps, &m.dev["mac"], &words, "servers", &[], NOW).unwrap();
        assert_eq!(
            sentence,
            format!(
                "Delete servers: {} leave it; the 2 rules that name it are revoked: \"everyone may open a shell on servers\", \"guests never open a shell on servers\"",
                names(&m.set(&["build-1", "dovm"])).join(", ")
            ),
            "every member and every rule, whole"
        );
        let untags = objs.iter().filter(|o| matches!(o, Object::Untag { group, .. } if *group == gid("servers"))).count();
        let revokes: BTreeSet<Hash> = objs.iter().filter_map(|o| match o { Object::Revoke { grant } => Some(*grant), _ => None }).collect();
        assert_eq!((untags, objs.len()), (2, 4), "{objs:?}");
        assert_eq!(revokes, [shell, never].into(), "the rules naming it by id, not the pattern, not another group's");
        // The preview: who loses what, and nothing signed.
        let (gains, loses) = rules_view::preview(m.ps.store(), None, m.ps.local_state(), NOW, &objs).unwrap();
        assert!(loses.iter().any(|c| c.device == m.dev["mac"] && c.on == m.dev["dovm"] && c.verb == "shell"), "{loses:?}");
        assert!(loses.iter().any(|c| c.device == m.dev["dovm"] && c.on == m.dev["mac"] && c.verb == "files"), "the pattern matched the group's name: {loses:?}");
        assert!(gains.is_empty(), "{gains:?}");
        assert!(m.may("mac", AVerb::Shell, "dovm"), "a preview signs nothing");
        for o in objs {
            m.add(o);
        }
        // Members gone, rules handled, the group gone.
        let (groups, default, _) = rules_view::group_rows(m.ps.store(), None, m.ps.local_state(), NOW);
        assert!(groups.iter().all(|g| g.id != gid("servers")), "nothing holds servers: not listed");
        assert!(groups.iter().any(|g| g.id == gid("guests")) && groups.iter().any(|g| g.id == gid("laptops")));
        assert!(default.contains(&m.dev["dovm"]) && default.contains(&m.dev["build-1"]), "its members are in @default");
        assert!(rules_view::group_holds(m.ps.store(), None, m.ps.local_state(), NOW, &gid("servers")).is_empty());
        let rows = rules_view::rule_rows(m.ps.store(), None, m.ps.local_state(), NOW);
        let state = |h: Hash| rows.iter().find(|r| r.name == h).unwrap().state;
        assert_eq!([state(shell), state(never), state(pattern), state(folders)], ["revoked", "revoked", "counts", "counts"]);
        assert!(!m.may("mac", AVerb::Shell, "dovm") && m.may("mac", AVerb::Folders, "dovm"));
        crate::access_target::set_group_labels(m.ps.store());
        let words = crate::access_target::Words::of(m.ps.store());
        let again = delete_plan(&m.ps, &m.dev["mac"], &words, "servers", &[], NOW).unwrap_err().to_string();
        assert_eq!(again, "no group named servers here (`tunlion groups` lists them)", "a deleted group answers to no name");
        let by_id = filament_peerloop::access_contract::plan_delete(m.ps.store(), None, m.ps.local_state(), NOW, gid("servers"), "servers", &labels());
        assert_eq!(by_id.unwrap_err(), "servers has no members and no rule names it: there is nothing to delete");
        // Its name is free: another group may take it, and naming it makes a
        // new group, never the deleted one again.
        let (objs, sentence) = rename_plan(&m.ps, &m.dev["mac"], &words, "laptops", &["servers".into()], NOW).unwrap();
        assert_eq!(sentence, "laptops is renamed servers");
        assert!(matches!(&objs[..], [Object::GroupRename { group, .. }] if *group == gid("laptops")));
        let fresh = words.group_or_new("servers").unwrap();
        assert_ne!(fresh, gid("servers"), "a new group");
        assert!(matches!(&words.makes.borrow()[..], [Object::GroupMake { name, .. }] if name == "servers"), "made with the rule that names it");
        let (objs, _) = member_plan(&m.ps, &m.dev["mac"], &crate::access_target::Words::of(m.ps.store()), "servers", true, &[device_id(&m.dev["dovm"])], NOW).unwrap();
        assert!(objs.iter().all(|o| !matches!(o, Object::Tag { group, .. } if *group == gid("servers"))), "never the deleted group's id: {objs:?}");
        for o in objs {
            m.add(o);
        }
        assert!(!m.may("mac", AVerb::Shell, "dovm"), "a deleted group's rules stay revoked");
    }

    /// A device whose enrolment ended keeps its tag: deleting the group ends
    /// that tag too and names the device, so enrolling it again does not
    /// bring back the group without the never that held it back.
    #[test]
    fn a_delete_ends_the_tags_of_devices_whose_membership_ended() {
        let _cfg = crate::tests::scratch_config_dir("rules-delete-ended");
        let mut m = mesh("delete-ended");
        let laptop = key(41);
        m.add(Object::Enrol { device: laptop, until: Some(NOW - 60), name: Some("laptop".into()) });
        m.add(Object::GroupMake { group: gid("contractors"), name: "contractors".into() });
        m.add(Object::Tag { device: laptop, group: gid("contractors"), nonce: nonce("laptop", "contractors") });
        let never = m.add(Object::Never { who: Grantee::Group(gid("contractors")), verb: Verb::Shell, on: Target::Group(gid("servers")) });
        crate::access_target::set_group_labels(m.ps.store());
        let words = crate::access_target::Words::of(m.ps.store());
        let (objs, sentence) = delete_plan(&m.ps, &m.dev["mac"], &words, "contractors", &[], NOW).unwrap();
        assert_eq!(
            sentence,
            format!("Delete contractors: {} (membership ended) leaves it; the rule \"contractors never open a shell on servers\" is revoked", label(&laptop))
        );
        assert_eq!(
            objs,
            vec![
                Object::Untag { device: laptop, group: gid("contractors"), of: tunlion_objects::Ends::Tag(nonce("laptop", "contractors")) },
                Object::Revoke { grant: never },
            ]
        );
        for o in objs {
            m.add(o);
        }
        // The owner renews the laptop: it is in no group, and no group is back.
        m.add(Object::Enrol { device: laptop, until: None, name: Some("laptop".into()) });
        let groups = rules_view::device_groups(m.ps.store(), None, m.ps.local_state(), NOW);
        assert!(groups.get(&laptop).is_some_and(|g| g.is_empty()), "{groups:?}");
        assert!(rules_view::group_rows(m.ps.store(), None, m.ps.local_state(), NOW).0.iter().all(|g| g.id != gid("contractors")));
    }

    /// A group is there while something holds it: a group every member left,
    /// with no rule and no open key, is gone from `groups`; one only a rule
    /// names stays, and its delete is that rule's revoke.
    #[test]
    fn a_group_nothing_holds_is_gone_and_a_rule_alone_holds_one() {
        let _cfg = crate::tests::scratch_config_dir("rules-holds");
        let mut m = mesh("holds");
        let out = Object::Untag { device: m.dev["guest-ipad"], group: gid("guests"), of: tunlion_objects::Ends::Tag(nonce("guest-ipad", "guests")) };
        m.add(out);
        let listed = |m: &Mesh, g: &str| rules_view::group_rows(m.ps.store(), None, m.ps.local_state(), NOW).0.iter().any(|r| r.id == gid(g));
        assert!(!listed(&m, "guests"), "its last member left and nothing names it");
        m.add(Object::GroupMake { group: gid("lab"), name: "lab".into() });
        let rule = m.add(Object::Grant(Grant { from: Grantee::Group(gid("lab")), verb: GrantVerb::Use(Verb::Files), target: Target::Default, until: None, intro: None, accounts: None }));
        assert!(listed(&m, "lab"), "a rule names it before it has members");
        crate::access_target::set_group_labels(m.ps.store());
        let words = crate::access_target::Words::of(m.ps.store());
        let (objs, sentence) = delete_plan(&m.ps, &m.dev["mac"], &words, "lab", &[], NOW).unwrap();
        assert_eq!(objs, vec![Object::Revoke { grant: rule }]);
        assert_eq!(sentence, "Delete lab: no device is in it; the rule \"lab may send files to @default\" is revoked");
    }

    /// What a delete refuses, each in one sentence: @default and @all (tunlion
    /// computes them), a group with an open join key into it (the key named),
    /// a group of services, and devices after the word delete.
    #[test]
    fn a_delete_refuses_computed_sets_open_keys_and_services() {
        let _cfg = crate::tests::scratch_config_dir("rules-delete-refusals");
        let mut m = mesh("delete-refusals");
        crate::access_target::set_group_labels(m.ps.store());
        let words = crate::access_target::Words::of(m.ps.store());
        let refused = |m: &Mesh, words: &crate::access_target::Words, g: &str, args: &[String]| delete_plan(&m.ps, &m.dev["mac"], words, g, args, NOW).unwrap_err().to_string();
        for set in ["@default", "@all"] {
            assert_eq!(
                refused(&m, &words, set, &[]),
                "@default and @all are not groups you made: tunlion computes them (the devices in no group, and every device), so they cannot be deleted"
            );
        }
        assert_eq!(refused(&m, &words, "servers", &["dovm".into()]), "delete takes no devices: it takes every member out of the group");
        m.add(Object::AuthKey { key_id: [7; 8], public: [8; 32], groups: vec![gid("laptops")], uses: None, expires: NOW + 3600, ephemeral: false, own: false, name: None });
        assert_eq!(
            refused(&m, &words, "laptops", &[]),
            "join key 0707070707070707 still admits new devices into laptops: revoke it first (`tunlion join-key revoke 0707070707070707`), then delete the group"
        );
        m.add(Object::GroupMake { group: gid("media"), name: "media".into() });
        m.add(Object::SvcTag { device: m.dev["dovm"], service: "jellyfin".into(), group: gid("media") });
        crate::access_target::set_group_labels(m.ps.store());
        let words = crate::access_target::Words::of(m.ps.store());
        assert_eq!(refused(&m, &words, "media", &[]), "media is a group of services: only a group of devices can be deleted");
    }

    /// One function decides what a delete removes: the CLI and the phone's
    /// core both call `access_contract::plan_delete`, and no other source
    /// builds a delete of its own (production code only, tests left out).
    #[test]
    fn one_function_decides_what_a_delete_removes() {
        let (mut defs, mut callers) = (Vec::new(), Vec::new());
        for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src", "crates", "desktop"]) {
            let text = tunlion_source_scan::production(&text);
            if text.contains("fn plan_delete(") {
                defs.push(rel.clone());
            }
            if text.contains("contract::plan_delete(") {
                callers.push(rel);
            }
        }
        callers.sort();
        assert_eq!(defs, ["crates/filament-peerloop/src/access_contract.rs"]);
        assert_eq!(callers, ["cli/src/rules_cmd.rs", "crates/tunlion-core/src/access_rules.rs"]);
    }

    /// The refusal for an unquoted `*`: several words that are files here and
    /// not devices or groups, on either side; a word a device or group owns is
    /// never taken for a file.
    #[test]
    fn an_expanded_star_is_refused_with_what_to_type() {
        let files = |w: &str| ["a.txt", "b.md", "notes"].contains(&w);
        let known = |w: &str| w == "servers";
        let refuse = |who: &str, verb: &str, more: &[&str], on: Option<&str>| {
            crate::grant_cmd::rule_words(who.into(), verb.into(), more.iter().map(|s| s.to_string()).collect(), on, files, known)
                .unwrap_err()
                .to_string()
        };
        let e = refuse("a.txt", "b.md", &["notes", "shell"], None);
        assert!(e.contains("write '*' in quotes, or @all"), "{e}");
        assert!(e.contains("a.txt"), "{e}");
        let e = refuse("laptops", "shell", &["b.md", "notes"], Some("a.txt"));
        assert!(e.contains("write '*' in quotes, or @all"), "--on *: {e}");
        let e = refuse("servers", "a.txt", &["shell"], None);
        assert!(!e.contains("quotes, or @all"), "a known group is no file: {e}");
        assert_eq!(
            crate::grant_cmd::rule_words("laptops".into(), "shell".into(), vec![], None, files, known).unwrap(),
            ("laptops".to_string(), "shell".to_string())
        );
        // One file alone, read as a selector: the same refusal.
        assert!(crate::access_target::star_refusal(&["notes".into()], files, known).is_some());
        assert!(crate::access_target::star_refusal(&["servers".into()], files, known).is_none());
    }

    /// Selectors on both sides, and the typed refusals.
    #[test]
    fn selectors_read_the_same_on_both_sides() {
        use crate::access_target::{kind_refusal, parse_on, parse_who, Words};
        let _cfg = crate::tests::scratch_config_dir("rules-selectors");
        let mut m = mesh("selectors");
        m.add(Object::GroupMake { group: gid("media"), name: "media".into() });
        m.add(Object::SvcTag { device: m.dev["dovm"], service: "jellyfin".into(), group: gid("media") });
        let words = Words { is_file: |_| false, ..Words::of(m.ps.store()) };
        let st = m.ps.store();
        let me = m.dev["mac"];
        for (w, want) in [
            ("@all", Grantee::All),
            ("*", Grantee::All),
            ("@default", Grantee::Default),
            ("web-*", Grantee::Pattern("web-*".into())),
            ("servers", Grantee::Group(tunlion_objects::test_group("servers"))),
            ("group:servers", Grantee::Group(gid("servers"))),
        ] {
            assert_eq!(parse_who(w, st, &words).unwrap(), want, "{w}");
        }
        for (w, want) in [("@all", Target::All), ("@default", Target::Default), ("*-db", Target::Pattern("*-db".into())), ("media", Target::ServiceGroup(tunlion_objects::test_group("media")))] {
            assert_eq!(parse_on(Some(w), me, st, &words).unwrap(), want, "{w}");
        }
        // A group named for the first time is made by the command that names it.
        let Grantee::Group(new) = parse_who("group:new", st, &words).unwrap() else { panic!("a group") };
        assert!(matches!(words.makes.borrow().as_slice(), [Object::GroupMake { group, name }] if *group == new && name == "new"));
        assert_eq!(parse_who("group:new", st, &words).unwrap(), Grantee::Group(new), "made once per command");
        assert!(parse_who("media", st, &words).unwrap_err().to_string().contains("group of services"));
        assert!(parse_who("@everyone", st, &words).is_err());
        assert!(parse_who("web*/x", st, &words).is_err());
        let e = parse_who("nosuch", st, &words).unwrap_err().to_string();
        assert!(e.contains("no device or group 'nosuch'") && e.contains("group:nosuch"), "{e}");
        assert!(crate::access_target::group_name("@mine").is_err());
        assert!(kind_refusal(&GrantVerb::Use(Verb::Shell), &Target::ServiceGroup(tunlion_objects::test_group("media"))).is_some());
        assert!(kind_refusal(&GrantVerb::Connect, &Target::Group(tunlion_objects::test_group("servers"))).is_some());
        assert!(kind_refusal(&GrantVerb::Connect, &Target::ServiceGroup(tunlion_objects::test_group("media"))).is_none());
        let _ = device_id(&me);
    }
}
