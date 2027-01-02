//! Rules and groups on the phone: the same operations as the CLI's `rules`,
//! `groups`, `group <g> add|remove|rename|delete`, `grant`/`never` with `--preview`
//! and `pending confirm|discard <name>`, answering in the same JSON
//! (`filament_peerloop::access_contract`), so both apps read one contract.
//! A change is signed by this phone's chip key behind its prompt, whose
//! words are the change's sentence built here.

use std::path::Path;

use filament_peerloop::access_contract::{self as contract, Labels};
use filament_peerloop::access_store::{hash_id, now_utc_secs, GroupLabel, PersistentAccessStore};
use filament_peerloop::rules_view;
use serde_json::{json, Value};
use tunlion_objects::{BatchItem, DeviceKey, Grantee, GroupId, Object, PublicKey, Target};

use crate::owner_key::{self, OwnerPrompt, OwnerSigner};
use crate::CoreError;

fn store(dir: &Path) -> Result<(PersistentAccessStore, DeviceKey), CoreError> {
    let me = owner_key::self_device_key(dir).ok_or_else(|| CoreError::Identity("this phone has no device key yet".into()))?;
    let mut ps = owner_key::open_rooted_store(dir)?
        .ok_or_else(|| CoreError::Refused("this phone is not one of your devices yet".into()))?;
    ps.reload_incremental().map_err(|e| CoreError::Engine(e.to_string()))?;
    Ok((ps, me))
}

/// Each group's name now, as this phone's live credentials count them.
fn group_names(ps: &PersistentAccessStore, me: &DeviceKey, now: u64) -> std::collections::BTreeMap<GroupId, String> {
    rules_view::group_book(ps.store(), Some(me), ps.local_state(), now)
        .into_iter()
        .map(|(g, (l, _))| {
            (g, match l {
                GroupLabel::Named(n) => n,
                GroupLabel::Disputed(ns) => ns.join(" / "),
            })
        })
        .collect()
}

/// How the phone names devices: the name the owner gave each (the one name
/// every device shows), else this phone's record name, else the short key.
pub(crate) fn namer<'a>(dir: &'a Path, ps: &PersistentAccessStore, me: &DeviceKey, now: u64) -> impl Fn(&DeviceKey) -> String + 'a {
    let given = filament_peerloop::access_store::owner_given_names(ps.store(), Some(me), ps.local_state(), now);
    move |d: &DeviceKey| {
        given
            .get(d)
            .map(|n| filament_peerloop::owner_words::shown(n))
            .or_else(|| owner_key::record_name(dir, d))
            .unwrap_or_else(|| filament_peerloop::access_store::device_id(d)[..12].to_string())
    }
}

/// Who signed a rule: a device's name, the device holding the credential, or
/// the credential's label.
fn signed_by(name: &dyn Fn(&DeviceKey) -> String, ps: &PersistentAccessStore, pk: &PublicKey) -> String {
    let declared = ps.store().iter().find_map(|(_, s)| match &s.object {
        Object::Genesis { cred } | Object::CredAdd { cred } if cred.key == *pk => Some(cred.clone()),
        _ => None,
    });
    match (declared, pk.device_key()) {
        (Some(c), _) => c.held_on.as_ref().map(name).unwrap_or(c.label),
        (None, Some(d)) => name(&d),
        (None, None) => filament_peerloop::access_store::cred_id(pk)[..12].to_string(),
    }
}

/// `rules --json`: every grant and never with its reach now, then the rules
/// queued on this phone.
pub(crate) fn rules(dir: &Path) -> Result<String, CoreError> {
    let (ps, me) = store(dir)?;
    let now = now_utc_secs();
    let names = namer(dir, &ps, &me, now);
    let l = Labels { device: &names, groups: group_names(&ps, &me, now), own_mesh: Some(*ps.store().root()) };
    let rows = rules_view::rule_rows(ps.store(), Some(&me), ps.local_state(), now);
    let mut out: Vec<Value> = rows.iter().map(|r| contract::rule_json(r, &signed_by(&names, &ps, &r.signer), &l)).collect();
    let allowances = rules_view::live_allowances(ps.store(), Some(&me), ps.local_state(), now);
    let top = contract::with_allowances(&mut out, &rows, &allowances, &|pk| signed_by(&names, &ps, pk), &l);
    for (name, object, queued_by) in pending(dir)? {
        let (kind, who, verb, on, until) = match &object {
            Object::Grant(g) => (rules_view::RuleKind::Grant, g.from.clone(), filament_peerloop::owner_words::grant_verb_name(&g.verb), g.target.clone(), g.until),
            Object::Never { who, verb, on } => (
                rules_view::RuleKind::Never,
                who.clone(),
                filament_peerloop::owner_words::grant_verb_name(&tunlion_objects::GrantVerb::Use(*verb)),
                on.clone(),
                None,
            ),
            _ => continue,
        };
        let (b, enow) = filament_peerloop::access_store::bridge_with(ps.store(), Some(&me), ps.local_state(), now, &[])
            .ok_or_else(|| CoreError::Refused("no owner credential counts here".into()))?;
        let e = b.engine(enow);
        out.push(json!({
            "name": name,
            "kind": kind.word(),
            "who": contract::who_json(&who, &l),
            "exit": contract::verb_exit(&verb),
            "verb": verb,
            "on": contract::on_json(&on, &l),
            "until": until,
            "who_matches": contract::names(&rules_view::who_matches(&e, &who), &l),
            "on_matches": contract::names(&rules_view::on_matches(&e, ps.store(), &on), &l),
            "overridden_by": [],
            "sentence": contract::rule_sentence(kind, &who, &verb, &on, &l),
            "signed_by": names(&queued_by),
            "state": "queued",
        }));
    }
    // The core's clock: what a client words every end and time left against.
    Ok(json!({ "ok": true, "now": now, "rules": out, "allowances": top }).to_string())
}

/// `groups --json`.
pub(crate) fn groups(dir: &Path) -> Result<String, CoreError> {
    let (ps, me) = store(dir)?;
    let now = now_utc_secs();
    let names = namer(dir, &ps, &me, now);
    let l = Labels { device: &names, groups: group_names(&ps, &me, now), own_mesh: Some(*ps.store().root()) };
    Ok(contract::groups_json(ps.store(), Some(&me), ps.local_state(), now, &l).to_string())
}

fn usage(e: impl Into<String>) -> CoreError {
    CoreError::Usage(e.into())
}

fn random16() -> [u8; 16] {
    let mut b = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b).expect("system random");
    b
}

/// The objects a change request makes, and its sentence. The request is the
/// contract's JSON:
/// `{"op":"grant","who":<selector>,"verb":"shell","on":<selector>,"until":<unix>|null}`,
/// `{"op":"never","who":..,"verb":..,"on":..}`,
/// `{"op":"group_add"|"group_remove","group":{"id":<32 hex>}|{"name":<new>},"devices":[<64 hex>..]}`,
/// `{"op":"group_rename","group":{"id":<32 hex>},"name":<new>}`,
/// `{"op":"group_delete","group":{"id":<32 hex>}}` (every member out, every
/// rule naming it revoked),
/// `{"op":"revoke","name":<name or 6+ hex>}` (a grant, a never or an allowance),
/// `{"op":"extend","name":<64 hex>,"until":<unix>}` (a grant again with a
/// new end, and the old one revoked, in one signature).
fn plan(dir: &Path, ps: &PersistentAccessStore, me: &DeviceKey, now: u64, req: &Value) -> Result<(Vec<Object>, String, String), CoreError> {
    let names = namer(dir, ps, me, now);
    let l = Labels { device: &names, groups: group_names(ps, me, now), own_mesh: Some(*ps.store().root()) };
    let op = req["op"].as_str().unwrap_or_default().to_string();
    let (objects, sentence) = match op.as_str() {
        "grant" => {
            let who = contract::who_of(&req["who"]).map_err(usage)?;
            let on = contract::on_of(&req["on"]).map_err(usage)?;
            let verb = contract::grant_verb_of(req["verb"].as_str().unwrap_or_default()).map_err(usage)?;
            if let Some(why) = contract::kind_refusal(&verb, &on) {
                return Err(usage(why));
            }
            let until = req["until"].as_u64();
            if until.is_some_and(|u| u <= now) {
                return Err(usage("that end has already passed"));
            }
            if matches!(&who, Grantee::Device(d) if !filament_peerloop::access_store::member_keys(ps.store(), Some(me), ps.local_state(), now).contains(d))
            {
                return Err(CoreError::Refused("that device is not a member of your mesh: a grant to it rests on its pairing, which only the device it pairs with holds".into()));
            }
            let g = filament_peerloop::owner_plan::grant_object(who, verb, on, until, None, None);
            let s = contract::grant_sentence(&g, &l);
            (vec![Object::Grant(g)], s)
        }
        "never" => {
            let who = contract::who_of(&req["who"]).map_err(usage)?;
            let on = contract::on_of(&req["on"]).map_err(usage)?;
            if matches!(on, Target::Service(..) | Target::ServiceGroup(_)) {
                return Err(usage("a never is on devices, not on a service"));
            }
            let verb = contract::use_verb_of(req["verb"].as_str().unwrap_or_default()).map_err(usage)?;
            let s = contract::never_sentence(&who, verb, &on, &l);
            (vec![Object::Never { who, verb, on }], s)
        }
        "group_add" | "group_remove" => {
            let add = op == "group_add";
            let (gid, name, make) = match (req["group"]["id"].as_str(), req["group"]["name"].as_str()) {
                (Some(id), _) => {
                    let g = filament_peerloop::access_store::parse_group_id(id).ok_or_else(|| usage("a group id is 32 hex"))?;
                    (g, l.group(&g), None)
                }
                (None, Some(n)) if add => {
                    // A deleted group's name makes a new group, never the old one.
                    let held = rules_view::held_groups(ps.store(), Some(me), ps.local_state(), now);
                    let taken = l.groups.iter().find(|(g, v)| v.as_str() == n && held.contains(*g)).map(|(g, _)| *g);
                    match taken {
                        Some(g) => (g, n.to_string(), None),
                        None => {
                            let g = random16();
                            (g, n.to_string(), Some(Object::GroupMake { group: g, name: n.to_string() }))
                        }
                    }
                }
                _ => return Err(usage("name the group by its id")),
            };
            let devices: Vec<DeviceKey> = req["devices"]
                .as_array()
                .map(|a| a.iter().filter_map(|d| d.as_str().and_then(filament_peerloop::access_store::parse_device_id)).collect())
                .unwrap_or_default();
            if devices.is_empty() {
                return Err(usage("name the devices by their keys"));
            }
            contract::plan_members(ps.store(), Some(me), ps.local_state(), now, gid, &name, make, add, &devices, &mut random16, &l)
                .map_err(usage)?
        }
        "group_rename" => {
            let g = req["group"]["id"]
                .as_str()
                .and_then(filament_peerloop::access_store::parse_group_id)
                .ok_or_else(|| usage("name the group by its id"))?;
            let new = req["name"].as_str().unwrap_or_default().trim();
            if new.is_empty() || new.starts_with('@') || new.len() > 64 || new.chars().any(|c| c.is_whitespace() || matches!(c, '*' | ':' | '/')) {
                return Err(usage("a group's name: up to 64 characters, no spaces, no @ first, no * : or /"));
            }
            contract::plan_rename(ps.store(), Some(me), ps.local_state(), now, g, new, &l).map_err(usage)?
        }
        "group_delete" => {
            let g = req["group"]["id"]
                .as_str()
                .and_then(filament_peerloop::access_store::parse_group_id)
                .ok_or_else(|| usage("name the group by its id"))?;
            contract::plan_delete(ps.store(), Some(me), ps.local_state(), now, g, &l.group(&g), &l).map_err(usage)?
        }
        "revoke" => {
            // A grant, a never or an allowance, by the name `rules` shows (or
            // its first 6 or more characters): "End now".
            let want = req["name"].as_str().unwrap_or_default().trim().to_ascii_lowercase();
            if want.len() < 6 {
                return Err(usage("name the rule by its name or its first 6 or more characters"));
            }
            let mut hits: Vec<(tunlion_objects::Hash, String)> = rules_view::rule_rows(ps.store(), Some(me), ps.local_state(), now)
                .iter()
                .filter(|r| r.state != "revoked" && hash_id(&r.name).starts_with(&want))
                .map(|r| (r.name, contract::rule_sentence(r.kind, &r.who, &r.verb, &r.on, &l)))
                .collect();
            hits.extend(rules_view::live_allowances(ps.store(), Some(me), ps.local_state(), now).iter().filter(|a| hash_id(&a.name).starts_with(&want)).map(|a| {
                (a.name, format!("{} allowed anyway to {} {}", names(&a.subject), filament_peerloop::owner_words::verb_words(&a.verb), names(&a.device)))
            }));
            match hits.as_slice() {
                [(h, s)] => (vec![Object::Revoke { grant: *h }], format!("End: {s}")),
                [] => return Err(usage(format!("no rule named {want} counts here"))),
                _ => return Err(usage(format!("{want} names several rules: give more of the name"))),
            }
        }
        "extend" => {
            // A grant with an end, by its full name: the same grant again
            // with the new end and the old one revoked, in one signature.
            let want = req["name"].as_str().unwrap_or_default().trim().to_ascii_lowercase();
            let rows = rules_view::rule_rows(ps.store(), Some(me), ps.local_state(), now);
            let row = rows
                .iter()
                .find(|r| hash_id(&r.name) == want && r.state != "revoked")
                .ok_or_else(|| usage("name the rule by its full name, as the rules list gives it"))?;
            let until = req["until"].as_u64().ok_or_else(|| usage("a new end is a time (Unix seconds)"))?;
            if until <= now {
                return Err(usage("that end has already passed"));
            }
            let old = filament_peerloop::access_store::grant_rows(ps.store(), Some(me), ps.local_state(), now)
                .into_iter()
                .find(|g| g.name == row.name)
                .ok_or_else(|| usage("a never has no end to move: revoke it"))?;
            let s = contract::rule_sentence(row.kind, &row.who, &row.verb, &row.on, &l);
            let new = tunlion_objects::Grant { until: Some(until), ..old.grant };
            (vec![Object::Grant(new), Object::Revoke { grant: row.name }], format!("Extend: {s}"))
        }
        other => return Err(usage(format!("unknown change {other:?}"))),
    };
    Ok((objects, sentence, op))
}

/// A change's preview, as `--preview --json` gives it. Signs nothing.
pub(crate) fn preview(dir: &Path, request: &str) -> Result<String, CoreError> {
    let req: Value = serde_json::from_str(request).map_err(|e| usage(format!("the request is not JSON: {e}")))?;
    let (ps, me) = store(dir)?;
    let now = now_utc_secs();
    let (objects, sentence, _) = plan(dir, &ps, &me, now, &req)?;
    let names = namer(dir, &ps, &me, now);
    let l = Labels { device: &names, groups: group_names(&ps, &me, now), own_mesh: Some(*ps.store().root()) };
    contract::preview_json(ps.store(), Some(&me), ps.local_state(), now, &objects, &sentence, &l)
        .map(|v| v.to_string())
        .ok_or_else(|| CoreError::Refused("no owner credential counts here, so nothing could sign this".into()))
}

/// Sign `objects` (one, or one batch of them) with the chip key behind a
/// prompt whose title is `sentence`, and record it.
fn sign_and_record(dir: &Path, me: DeviceKey, objects: Vec<Object>, sentence: &str, signer: &dyn OwnerSigner) -> Result<String, CoreError> {
    let object = match objects.as_slice() {
        [one] => one.clone(),
        many => {
            let items: Vec<BatchItem> = many.iter().map(|o| BatchItem { queued_by: me, object: o.clone() }).collect();
            tunlion_owner_proof::batch::batch(&items).map_err(|e| CoreError::Refused(e.to_string()))?
        }
    };
    let prompt = OwnerPrompt { title: sentence.to_string(), detail: String::new(), subtitle: String::new() };
    let signed = owner_key::sign_owner_object(dir, object, signer, prompt)?;
    let (mut ps, _) = store(dir)?;
    ps.insert_signed(&signed).map_err(|e| CoreError::Refused(format!("it was not recorded: {e}")))?;
    let _ = tunlion_client::tell_daemon_access_changed(dir, tunlion_client::Confirm::Wait);
    Ok(hash_id(&signed.hash()))
}

/// Make the change: the chip key signs it after its prompt. The answer is
/// the CLI's: `{"ok":true,"action","summary","hash","signed_by":"owner proof"}`.
pub(crate) fn apply(dir: &Path, request: &str, signer: &dyn OwnerSigner) -> Result<String, CoreError> {
    let req: Value = serde_json::from_str(request).map_err(|e| usage(format!("the request is not JSON: {e}")))?;
    let (ps, me) = store(dir)?;
    let now = now_utc_secs();
    let (objects, sentence, op) = plan(dir, &ps, &me, now, &req)?;
    drop(ps);
    let hash = sign_and_record(dir, me, objects, &sentence, signer)?;
    let action = op.replace('_', " ");
    Ok(json!({"ok": true, "action": action, "summary": sentence, "hash": hash, "signed_by": "owner proof"}).to_string())
}

fn pending_path(dir: &Path) -> std::path::PathBuf {
    dir.join("access").join("pending.json")
}

fn pending_raw(dir: &Path) -> Result<Vec<Value>, CoreError> {
    match std::fs::read_to_string(pending_path(dir)) {
        Ok(raw) => serde_json::from_str(&raw).map_err(|e| CoreError::Engine(format!("corrupt pending queue: {e}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(CoreError::Engine(e.to_string())),
    }
}

/// One queued change: its name, its object and who queued it.
fn decode(e: &Value) -> Option<(String, Object, DeviceKey)> {
    let kind = e["kind"].as_str()?;
    let body = e["body_cbor_hex"].as_str()?;
    let bytes = hex::decode(body).ok()?;
    let v = tunlion_objects::cbor::decode(&bytes).ok()?;
    let object = Object::from_body(tunlion_objects::Kind::parse(kind)?, &v).ok()?;
    let by = filament_peerloop::access_store::parse_device_id(e["queued_by"].as_str()?)?;
    Some((contract::pending_name(kind, body), object, by))
}

fn pending(dir: &Path) -> Result<Vec<(String, Object, DeviceKey)>, CoreError> {
    Ok(pending_raw(dir)?.iter().filter_map(decode).collect())
}

/// The one queued change `name` (or its first 6 or more characters) names.
fn find(entries: &[Value], name: &str) -> Result<usize, CoreError> {
    let want = name.trim().to_ascii_lowercase();
    if want.len() < 6 {
        return Err(usage("name a queued change by its name or its first 6 or more characters"));
    }
    let hits: Vec<usize> =
        (0..entries.len()).filter(|i| decode(&entries[*i]).is_some_and(|(n, ..)| n.starts_with(&want))).collect();
    match hits.as_slice() {
        [one] => Ok(*one),
        [] => Err(usage(format!("no queued change named {want}"))),
        _ => Err(usage(format!("{want} names several queued changes: give more of the name"))),
    }
}

fn save(dir: &Path, entries: &[Value]) -> Result<(), CoreError> {
    let raw = serde_json::to_string_pretty(entries).map_err(|e| CoreError::Engine(e.to_string()))?;
    secret_write::SecretFile::write_str(&pending_path(dir), &raw).map_err(|e| CoreError::Engine(e.to_string()))
}

/// Confirm one queued change: the chip key signs it after its prompt, and it
/// leaves the queue.
pub(crate) fn pending_confirm(dir: &Path, name: &str, signer: &dyn OwnerSigner) -> Result<String, CoreError> {
    let mut entries = pending_raw(dir)?;
    let i = find(&entries, name)?;
    let (n, object, _) = decode(&entries[i]).ok_or_else(|| CoreError::Engine("corrupt pending entry".into()))?;
    let (_, me) = store(dir)?;
    let sentence = filament_peerloop::owner_words::describe_object_raw(&object);
    let hash = sign_and_record(dir, me, vec![object], &sentence, signer)?;
    entries.remove(i);
    save(dir, &entries)?;
    Ok(json!({"ok": true, "confirmed": n, "hash": hash, "pending": entries.len()}).to_string())
}

/// Discard one queued change.
pub(crate) fn pending_discard(dir: &Path, name: &str) -> Result<String, CoreError> {
    let mut entries = pending_raw(dir)?;
    let i = find(&entries, name)?;
    let gone = entries.remove(i);
    save(dir, &entries)?;
    let n = decode(&gone).map(|(n, ..)| n).unwrap_or_default();
    Ok(json!({"ok": true, "discarded": n, "pending": entries.len()}).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_key::tests::{joined_phone, words, SoftChip};
    use tunlion_objects::Signed;
    use tunlion_owner_proof::phrase::RecoveryPhrase;

    /// A phone in a mesh with its chip key enrolled, and two more devices:
    /// dovm in servers (made with its name), pop-os in no group.
    fn phone() -> (tempfile::TempDir, DeviceKey, SoftChip, RecoveryPhrase, DeviceKey, DeviceKey) {
        let phrase = RecoveryPhrase::generate().unwrap();
        let (dir, me) = joined_phone(&phrase);
        let chip = SoftChip::new(7);
        owner_key::enrol(dir.path(), &chip.public(), &words(&phrase), &chip).unwrap();
        let (dovm, pop) = ([0x21; 32], [0x22; 32]);
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let by_owner = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
        let mut ps = PersistentAccessStore::open(dir.path()).unwrap();
        let servers = tunlion_objects::test_group("servers");
        for o in [
            Object::Enrol { device: dovm, until: None, name: Some("dovm".into()) },
            Object::Enrol { device: pop, until: None, name: Some("pop-os".into()) },
            Object::GroupMake { group: servers, name: "servers".into() },
            Object::Tag { device: dovm, group: servers, nonce: [1; 16] },
        ] {
            ps.insert_signed(&by_owner(o)).unwrap();
        }
        (dir, me, chip, phrase, dovm, pop)
    }

    fn v(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }

    /// The phone answers in the CLI's JSON: groups with ids, rules with their
    /// reach; a grant previews, then signs behind one prompt naming it.
    #[test]
    fn the_phone_reads_and_changes_rules_in_the_clis_json() {
        let (dir, _me, chip, _p, dovm, pop) = phone();
        let d = dir.path();
        let servers = filament_peerloop::access_store::group_id(&tunlion_objects::test_group("servers"));
        let g = v(&groups(d).unwrap());
        let row = g["groups"].as_array().unwrap().iter().find(|r| r["id"] == servers.as_str()).unwrap().clone();
        assert_eq!(row["name"], "servers");
        assert_eq!(row["kind"], "devices");
        assert_eq!(row["members"].as_array().unwrap().len(), 1);
        assert!(g["groups"].as_array().unwrap().iter().any(|r| r["name"] == "@default" && r["computed"] == true));

        let req = json!({"op": "grant", "who": {"type": "all"}, "verb": "shell", "on": {"type": "group", "id": servers}, "until": null}).to_string();
        let p = v(&preview(d, &req).unwrap());
        assert_eq!(p["ok"], true);
        assert_eq!(p["sentence"], "everyone may open a shell on servers");
        assert!(p["gains"].as_array().unwrap().iter().any(|c| c["verb"] == "shell"), "{p}");
        assert!(p.get("who_matches").is_some() && p.get("on_matches").is_some());
        let prompts = chip.prompts.lock().unwrap().len();
        let done = v(&apply(d, &req, &chip).unwrap());
        assert_eq!(done["ok"], true);
        assert_eq!(done["summary"], "everyone may open a shell on servers");
        assert_eq!(chip.prompts.lock().unwrap().len(), prompts + 1, "one prompt");
        assert_eq!(chip.prompts.lock().unwrap().last().unwrap().title, "everyone may open a shell on servers");
        let r = v(&rules(d).unwrap());
        let rule = r["rules"].as_array().unwrap().iter().find(|x| x["kind"] == "grant" && x["verb"] == "shell").unwrap().clone();
        assert_eq!(rule["on"], json!({"type": "group", "name": "servers", "id": servers}));
        assert_eq!(rule["state"], "counts");
        assert!(rule["on_matches"].as_array().unwrap().iter().any(|n| n == "dovm"));

        // A group change by id, and a rename that keeps the rule.
        let add = json!({"op": "group_add", "group": {"id": servers}, "devices": [filament_peerloop::access_store::device_id(&pop)]}).to_string();
        assert_eq!(v(&preview(d, &add).unwrap())["sentence"], "pop-os joins servers");
        apply(d, &add, &chip).unwrap();
        let ren = json!({"op": "group_rename", "group": {"id": servers}, "name": "hosts"}).to_string();
        assert_eq!(v(&preview(d, &ren).unwrap())["sentence"], "servers is renamed hosts");
        apply(d, &ren, &chip).unwrap();
        let g = v(&groups(d).unwrap());
        let row = g["groups"].as_array().unwrap().iter().find(|r| r["id"] == servers.as_str()).unwrap().clone();
        assert_eq!(row["name"], "hosts");
        assert_eq!(row["members"].as_array().unwrap().len(), 2);
        assert_eq!(row["rules"].as_array().unwrap().len(), 1, "the rule still names it");
        let remove = json!({"op": "group_remove", "group": {"id": servers}, "devices": [filament_peerloop::access_store::device_id(&dovm)]}).to_string();
        assert_eq!(v(&preview(d, &remove).unwrap())["sentence"], "dovm leaves hosts");
        // A never, by selectors.
        let never = json!({"op": "never", "who": {"type": "device", "key": filament_peerloop::access_store::device_id(&pop)}, "verb": "shell", "on": {"type": "group", "id": servers}}).to_string();
        assert!(v(&preview(d, &never).unwrap())["loses"].as_array().unwrap().iter().any(|c| c["device"] == "pop-os"));
        // A delete: every member out and the rule naming it revoked, behind
        // one prompt; then the group is not listed.
        let del = json!({"op": "group_delete", "group": {"id": servers}}).to_string();
        let p = v(&preview(d, &del).unwrap());
        assert_eq!(p["sentence"], "Delete hosts: dovm, pop-os leave it; the rule \"everyone may open a shell on hosts\" is revoked");
        assert!(p["loses"].as_array().unwrap().iter().any(|c| c["verb"] == "shell" && c["on"] == "dovm"), "{p}");
        apply(d, &del, &chip).unwrap();
        let g = v(&groups(d).unwrap());
        assert!(g["groups"].as_array().unwrap().iter().all(|r| r["id"] != servers.as_str()), "{g}");
        // A bad request is a usage error, not a signature.
        assert!(matches!(preview(d, r#"{"op":"grant","who":{"type":"group","name":"servers"}}"#), Err(CoreError::Usage(_))));
    }

    /// An allowance ("allow it anyway") is listed next to the never it opens,
    /// opens exactly its subject, verb and device, and ends with End now.
    #[test]
    fn an_allowance_is_listed_beside_its_never_and_ends_on_revoke() {
        let (dir, me, chip, phrase, dovm, pop) = phone();
        let d = dir.path();
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let by_owner = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
        let mut ps = PersistentAccessStore::open(d).unwrap();
        for o in [
            Object::Grant(filament_peerloop::owner_plan::grant_object(Grantee::All, tunlion_objects::GrantVerb::Use(tunlion_objects::Verb::Shell), Target::All, None, None, None)),
            Object::Never { who: Grantee::All, verb: tunlion_objects::Verb::Shell, on: Target::All },
        ] {
            ps.insert_signed(&by_owner(o)).unwrap();
        }
        drop(ps);
        let shell = |t: &DeviceKey, s: &DeviceKey| {
            let ps = PersistentAccessStore::open(d).unwrap();
            filament_peerloop::access_store::decide(ps.store(), t, ps.local_state(), s, &tunlion_access::Ask::Use(tunlion_access::Verb::Shell), now_utc_secs()).0
        };
        assert!(!shell(&dovm, &pop), "the never wins");
        // The chip key (rank 2) allows pop a shell on dovm anyway.
        let allow = Object::Exception { device: dovm, subject: pop, verb: tunlion_objects::Verb::Shell, until: None };
        let prompt = OwnerPrompt { title: "allow".into(), detail: String::new(), subtitle: String::new() };
        let signed = owner_key::sign_owner_object(d, allow, &chip, prompt).unwrap();
        PersistentAccessStore::open(d).unwrap().insert_signed(&signed).unwrap();
        assert!(shell(&dovm, &pop), "the allowance opens its own subject, verb and device");
        assert!(!shell(&pop, &dovm) && !shell(&me, &pop), "and nothing else");
        let r = v(&rules(d).unwrap());
        let name = hash_id(&signed.hash());
        let never = r["rules"].as_array().unwrap().iter().find(|x| x["kind"] == "never").unwrap().clone();
        let beside = never["allowances"].as_array().unwrap();
        assert_eq!(beside.len(), 1, "{never}");
        assert_eq!(beside[0]["name"], name.as_str());
        assert_eq!(beside[0]["subject"], "pop-os");
        assert_eq!(beside[0]["device"], "dovm");
        assert_eq!(beside[0]["verb"], "shell");
        assert_eq!(beside[0]["until"], Value::Null);
        assert_eq!(r["allowances"].as_array().unwrap().len(), 1);
        // End now: the chip key signs the revoke.
        let end = json!({"op": "revoke", "name": name}).to_string();
        assert!(v(&preview(d, &end).unwrap())["loses"].as_array().unwrap().iter().any(|c| c["device"] == "pop-os" && c["on"] == "dovm"));
        apply(d, &end, &chip).unwrap();
        assert!(!shell(&dovm, &pop), "ended");
        assert!(v(&rules(d).unwrap())["allowances"].as_array().unwrap().is_empty());
    }

    /// One queued change is confirmed or discarded by its name.
    #[test]
    fn one_queued_change_is_confirmed_or_discarded_by_its_name() {
        let (dir, me, chip, _p, _dovm, pop) = phone();
        let d = dir.path();
        let mk = |o: &Object| {
            json!({"queued_by": filament_peerloop::access_store::device_id(&me), "kind": o.kind().name(),
                   "body_cbor_hex": hex::encode(tunlion_objects::cbor::encode(&o.body()))})
        };
        let a = Object::Never { who: Grantee::Device(pop), verb: tunlion_objects::Verb::Shell, on: Target::All };
        let b = Object::Never { who: Grantee::Device(pop), verb: tunlion_objects::Verb::Files, on: Target::All };
        std::fs::create_dir_all(d.join("access")).unwrap();
        std::fs::write(pending_path(d), serde_json::to_string(&vec![mk(&a), mk(&b)]).unwrap()).unwrap();
        let r = v(&rules(d).unwrap());
        let queued: Vec<String> = r["rules"].as_array().unwrap().iter().filter(|x| x["state"] == "queued").map(|x| x["name"].as_str().unwrap().to_string()).collect();
        assert_eq!(queued.len(), 2);
        let done = v(&pending_confirm(d, &queued[0][..10], &chip).unwrap());
        assert_eq!(done["pending"], 1);
        let gone = v(&pending_discard(d, &queued[1]).unwrap());
        assert_eq!(gone["pending"], 0);
        let r = v(&rules(d).unwrap());
        assert!(r["rules"].as_array().unwrap().iter().any(|x| x["kind"] == "never" && x["state"] == "counts"));
        assert!(pending_discard(d, "abcdef").is_err());
    }

    /// The groups answer names each device with its key, which a change
    /// request names it by.
    #[test]
    fn the_groups_answer_names_each_device_with_its_key() {
        let (dir, me, _chip, _p, dovm, pop) = phone();
        let g = v(&groups(dir.path()).unwrap());
        let devices = g["devices"].as_array().expect("devices");
        for (name, key) in [("dovm", dovm), ("pop-os", pop)] {
            let row = devices.iter().find(|x| x["name"] == name).unwrap_or_else(|| panic!("{name} in {g}"));
            assert_eq!(row["key"], filament_peerloop::access_store::device_id(&key));
        }
        assert!(devices.iter().any(|x| x["key"] == filament_peerloop::access_store::device_id(&me)), "this phone too");
    }

    /// The rules answer carries the core's clock, so a phone words every end
    /// and time left against it, never its own wall clock.
    #[test]
    fn the_rules_answer_carries_the_cores_clock() {
        let (dir, ..) = phone();
        let before = now_utc_secs();
        let r = v(&rules(dir.path()).unwrap());
        let now = r["now"].as_u64().expect("now");
        assert!(now >= before && now <= now_utc_secs(), "{now}");
    }

    fn rules_in(d: &Path, verb: &str, state: &str) -> Vec<Value> {
        v(&rules(d).unwrap())["rules"].as_array().unwrap().iter().filter(|x| x["verb"] == verb && x["state"] == state).cloned().collect()
    }

    /// A rule ends by its name, a grant or a never, behind one prompt, and
    /// its preview says who loses; a grant with an end gets a new one in one
    /// signature. A revoked rule cannot be revoked twice.
    #[test]
    fn a_rule_ends_or_gets_a_new_end_by_its_name() {
        let (dir, _me, chip, _p, _dovm, pop) = phone();
        let d = dir.path();
        let servers = filament_peerloop::access_store::group_id(&tunlion_objects::test_group("servers"));
        let pop_id = filament_peerloop::access_store::device_id(&pop);
        let end = now_utc_secs() + 3600;
        let grant = json!({"op": "grant", "who": {"type": "device", "key": pop_id}, "verb": "files", "on": {"type": "group", "id": servers}, "until": end}).to_string();
        apply(d, &grant, &chip).unwrap();
        let first = rules_in(d, "files", "counts");
        assert_eq!(first.len(), 1);
        let name = first[0]["name"].as_str().unwrap().to_string();

        let extend = json!({"op": "extend", "name": name, "until": end + 3600}).to_string();
        let p = v(&preview(d, &extend).unwrap());
        assert_eq!(p["sentence"], "Extend: pop-os may send files to servers");
        let prompts = chip.prompts.lock().unwrap().len();
        apply(d, &extend, &chip).unwrap();
        assert_eq!(chip.prompts.lock().unwrap().len(), prompts + 1, "one prompt");
        let now = rules_in(d, "files", "counts");
        assert_eq!(now.len(), 1, "the new end replaces the old: {now:?}");
        assert_eq!(now[0]["until"], end + 3600);
        assert_ne!(now[0]["name"], name.as_str());
        assert_eq!(rules_in(d, "files", "revoked").len(), 1);

        let next = now[0]["name"].as_str().unwrap().to_string();
        let revoke = json!({"op": "revoke", "name": next}).to_string();
        let p = v(&preview(d, &revoke).unwrap());
        assert_eq!(p["sentence"], "End: pop-os may send files to servers");
        assert!(p["loses"].as_array().unwrap().iter().any(|c| c["device"] == "pop-os" && c["on"] == "dovm" && c["verb"] == "files"), "{p}");
        assert!(p["gains"].as_array().unwrap().is_empty(), "{p}");
        apply(d, &revoke, &chip).unwrap();
        assert!(rules_in(d, "files", "counts").is_empty());
        assert!(apply(d, &revoke, &chip).is_err(), "revoked twice: nothing is signed");

        // A never ends the same way; it has no end to move.
        let never = json!({"op": "never", "who": {"type": "device", "key": pop_id}, "verb": "shell", "on": {"type": "group", "id": servers}}).to_string();
        apply(d, &never, &chip).unwrap();
        let n = rules_in(d, "shell", "counts")[0]["name"].as_str().unwrap().to_string();
        assert!(matches!(preview(d, &json!({"op": "extend", "name": n, "until": end}).to_string()), Err(CoreError::Usage(_))));
        apply(d, &json!({"op": "revoke", "name": n}).to_string(), &chip).unwrap();
        assert!(rules_in(d, "shell", "counts").is_empty());
    }
}
