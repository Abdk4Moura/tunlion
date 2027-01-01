//! `tunlion freeze`, `tunlion unfreeze` and `tunlion remove`
//! (docs/design-access.md sections 4, 5 and 13). All three need owner proof.
//!
//! - **Freeze** is instant: the frozen device's sessions close everywhere and
//!   nothing its keys sign counts. The screen offers to revoke the join keys
//!   created on it, in the same confirmation.
//! - **Unfreeze** names the freeze; it exists to undo a thief's spite freeze.
//!   A freeze signed with a passkey or the phrase is final.
//! - **Remove** is permanent. What the device's owner keys added stops
//!   counting with it; the screen offers keep (re-signed in the same
//!   confirmation) or remove for each item.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use filament_peerloop::access_store::{
    AddedItem, PersistentAccessStore, added_by_device, device_id, effective_now, freezes_of, hash_id, now_utc_secs,
};
use filament_peerloop::owner_plan::{needs_rank2, removal_items, removal_objects};
use filament_peerloop::authkey_access::{AuthKeySummary, list_auth_keys};
use serde_json::json;
use tunlion_objects::{DeviceKey, Kind, Object, Store};
use tunlion_owner_proof::OwnerVerifier;

use crate::access_target::{label, resolve_device_as};
use crate::cli_def::OwnerAuthArgs;
use crate::exit_codes::{ExitKind, err};
use crate::owner_proof::{confirm_yes_no, describe_object, open_initialized_store};
use crate::owner_ceremony::{Ceremony, Entry, Outcome, Screen};
use crate::owner_sign;
use crate::ui;

/// What the engine says about `dev` now: (frozen, cut for good, cut).
fn cut_state(ps: &PersistentAccessStore, me: &DeviceKey, dev: &DeviceKey) -> (bool, bool, bool) {
    let clock = now_utc_secs();
    let now = effective_now(clock, ps.store(), Some(me), ps.local_state());
    let b = ps.bridge(Some(me), BTreeMap::new(), BTreeMap::new(), Vec::new(), clock);
    let e = b.engine(now);
    let id = device_id(dev);
    (e.is_frozen(&id), e.is_cut_final(&id), !e.device_ok(&id))
}

pub(crate) use filament_peerloop::owner_plan::keys_created_on;

/// The shared owner-actions rule (`filament_peerloop::owner_actions`), the
/// same one the core and the app refuse and offer by: a verb outside it is
/// refused with its reason before anything is asked.
fn refuse_by_the_rule(
    ps: &PersistentAccessStore,
    me: &DeviceKey,
    dev: &DeviceKey,
    verb: filament_peerloop::owner_actions::OwnerVerb,
) -> Result<()> {
    match filament_peerloop::owner_actions::refusal_in(ps, me, dev, verb, &label(dev), now_utc_secs()) {
        Some(why) => Err(err(ExitKind::Usage, why)),
        None => Ok(()),
    }
}

fn other_device(dev: &DeviceKey, me: &DeviceKey, verb: &str) -> Result<()> {
    if dev == me {
        return Err(err(ExitKind::Usage, format!("{verb} names another device; this one cannot {verb} itself")));
    }
    Ok(())
}

fn key_text(k: &AuthKeySummary) -> String {
    crate::access_target::shown(&format!(
        "{} ({}, {})",
        k.key_id,
        k.groups.join(", "),
        match k.uses {
            Some(n) => format!("{n} use{}", if n == 1 { "" } else { "s" }),
            None => "reusable".into(),
        }
    ))
}

/// `tunlion freeze <device>`. The join keys created on it are revoked with
/// the freeze unless a person at the prompt keeps them (design section 5).
pub(crate) async fn freeze_cmd(device: String, auth: OwnerAuthArgs, json_out: bool, yes: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let c = Ceremony::begin_owner_unlock(json_out, yes, &auth)?;
    let dev = resolve_device_as(&device, ps.store(), c.attended())?;
    other_device(&dev, &me, "freeze")?;
    refuse_by_the_rule(&ps, &me, &dev, filament_peerloop::owner_actions::OwnerVerb::Freeze)?;
    let now = now_utc_secs();
    let all_keys = list_auth_keys(ps.store(), Some(&me), ps.local_state(), now);
    let keys = keys_created_on(&all_keys, &dev);
    let name = label(&dev);
    let mut entries = vec![
        Entry::Say(format!("Freeze {name}? ({})", crate::pending_view::fingerprint(&dev))),
        Entry::Say("  Its sessions close everywhere now, and everything it added stops counting".into()),
        Entry::Say("  until you decide (keep or remove each one when you remove it).".into()),
        Entry::Say("  This is final: to use this device again later, you add it back as a new device.".into()),
    ];
    if !keys.is_empty() {
        entries.push(Entry::Say(format!(
            "  It created {} join key{}: {}",
            keys.len(),
            if keys.len() == 1 { "" } else { "s" },
            keys.iter().map(|k| key_text(k)).collect::<Vec<_>>().join("; ")
        )));
        entries.push(Entry::Ask {
            prompt: format!("  Revoke {} too?", if keys.len() == 1 { "it" } else { "them" }),
            default_yes: true,
        });
    }
    let answers = c.ask(&Screen { entries, question: format!("  Freeze {name} now?"), default_yes: false })?;
    let revoke_keys = if keys.is_empty() { true } else { answers[0] };
    let (objects, revoked) = filament_peerloop::owner_plan::freeze_objects(dev, &keys, revoke_keys, now);
    match c.finish(&mut ps, &objects, me, &auth, json_out, true).await? {
        Outcome::Challenged => Ok(()),
        Outcome::Queued { added, count, review } => {
            if json_out {
                ui::json_out(&json!({
                    "ok": false, "error": owner_sign::queued_error(), "action": "freeze", "device": device_id(&dev), "queued": true,
                    "revoke_keys": revoked, "added": added, "pending": count, "needs_review": review,
                }));
            } else {
                ui::say(&format!("{} freeze {name}{}", ui::paint(ui::Tone::Ok, "ok"), revoke_note(&revoked)));
                ui::say(&format!("  {}", owner_sign::queued_text(added, count)));
            }
            Err(owner_sign::queued_exit())
        }
        Outcome::Signed(signed) => {
            let freeze_name = owner_sign::names(&signed.object, &signed.signer, signed.hash())[0];
            if json_out {
                ui::json_out(&json!({
                    "ok": true, "action": "freeze", "device": device_id(&dev),
                    "freeze": hash_id(&freeze_name), "revoked_keys": revoked,
                }));
            } else {
                ui::say(&format!(
                    "{} {name} is frozen{} (freeze {})",
                    ui::paint(ui::Tone::Ok, "ok"),
                    revoke_note(&revoked),
                    owner_sign::short(&freeze_name)
                ));
                ui::say(&format!("  Later: `tunlion remove {name}` to remove it for good, keeping or dropping what it added."));
            }
            Ok(())
        }
    }
}

fn revoke_note(keys: &[String]) -> String {
    if keys.is_empty() { String::new() } else { format!(", join keys revoked: {}", keys.join(", ")) }
}

pub(crate) use filament_peerloop::owner_plan::rename_object;

/// Whether `name` is a device of the owner's mesh (enrolled, or named by an
/// owner object): its name is the owner's to change, by a signed `Rename`. A
/// pairing record that is no member keeps a local alias. Reads the one resolver.
pub(crate) fn names_an_enrolled_device(name: &str) -> bool {
    let given = crate::device_names::given_names_here();
    let key = crate::device_names::key_named(&crate::device_names::known_devices(), &given, name);
    key.is_some_and(|k| is_owners_device(&k))
}

/// Whether the device `key` is one of the owner's (named by an owner object,
/// this device, or enrolled): its name is the owner's to change, by a signed
/// `Rename`. The one test [`names_an_enrolled_device`] and `devices rename`'s
/// argument both read.
pub(crate) fn is_owners_device(key: &[u8; 32]) -> bool {
    crate::device_names::given_names_here().contains_key(key)
        || crate::overlay::overlay_pubkey_bytes().ok().as_ref() == Some(key)
        || crate::device_names::enrolled_members_here().contains(key)
}

/// Why this device cannot rename devices, or None when it is the owner's. Only
/// the owner's device names devices: the name is an owner-signed object. Pure
/// over the authority.
pub(crate) fn not_the_owner_says(config_dir: &std::path::Path) -> Option<String> {
    match filament_peerloop::owner_authority::owner_authority(config_dir) {
        filament_peerloop::owner_authority::OwnerAuthority::OwnerDevice => None,
        _ => Some(
            "only the owner names devices, and this device is not the owner's signing device: rename it with `devices rename` on the owner's device".to_string(),
        ),
    }
}

/// `tunlion devices rename <device> <name>`: the owner gives one of their
/// devices a new name, as a signed object every device reads. A device that is
/// not the owner's says so: only the owner names devices.
pub(crate) async fn rename_cmd(device: String, new_name: String, auth: OwnerAuthArgs, json_out: bool, yes: bool) -> Result<()> {
    rename_as(Some(device), new_name, auth, json_out, yes).await
}

/// `tunlion set name <name>` on one of the owner's devices
/// (`settings::set_own_name`): the signed rename of this device, the same
/// run as `devices rename` of it.
pub(crate) async fn rename_self(new_name: String, json_out: bool, yes: bool) -> Result<()> {
    rename_as(None, new_name, OwnerAuthArgs::default(), json_out, yes).await
}

/// The one rename run: `device` named, or this device (`None`). Without a
/// person at the prompt (the desktop app) it asks for the owner unlock, the
/// phone then Touch ID, as `freeze` and `remove` do; where neither is here
/// (an owner key held only in a file) it queues for `pending confirm`, which
/// signs at the terminal ([`owner_sign::unlock_or_queue`]). `--yes` queues,
/// as [`owner_sign::mode`] says for every owner action. A signed rename of
/// this device is also this device's `name` setting, so the two never part.
async fn rename_as(device: Option<String>, new_name: String, auth: OwnerAuthArgs, json_out: bool, yes: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    if let Some(why) = not_the_owner_says(&config_dir) {
        return Err(err(ExitKind::Denied, why));
    }
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let c = Ceremony::begin_owner_unlock(json_out, yes, &auth)?;
    let dev = match &device {
        Some(d) => crate::access_target::resolve_device_as(d, ps.store(), c.attended())?,
        None => me,
    };
    refuse_by_the_rule(&ps, &me, &dev, filament_peerloop::owner_actions::OwnerVerb::Rename)?;
    let taken: std::collections::BTreeMap<[u8; 32], String> = crate::device_names::taken_names_here().into_iter().collect();
    let Some(object) = rename_object(ps.store(), &taken, dev, &new_name, now_utc_secs()) else {
        return Err(err(ExitKind::Usage, format!("'{new_name}' leaves no usable name (letters, digits and dashes)")));
    };
    let Object::Rename { name: to, .. } = object.clone() else { unreachable!() };
    let c = if c.unlocks() {
        c.queue_without_unlock(crate::owner_proof::unattended_unlock_reachable(&config_dir, &ps, &me, &object))
    } else {
        c
    };
    let from = crate::access_target::label(&dev);
    c.ask(&Screen {
        entries: vec![Entry::Say(format!("Rename {from} ({}) to {to}.", crate::pending_view::fingerprint_long(&dev)))],
        question: "  Rename it?".into(),
        default_yes: false,
    })?;
    match c.finish(&mut ps, std::slice::from_ref(&object), me, &auth, json_out, true).await? {
        Outcome::Challenged => Ok(()),
        Outcome::Queued { added, count, review } => {
            if json_out {
                ui::json_out(&json!({
                    "ok": false, "error": owner_sign::queued_error(), "action": "rename", "device": device_id(&dev), "queued": true,
                    "added": added, "pending": count, "needs_review": review,
                }));
            } else {
                ui::say(&format!("{} rename {from} to {to}", ui::paint(ui::Tone::Ok, "ok")));
                ui::say(&format!("  {}", owner_sign::queued_text(added, count)));
            }
            Err(owner_sign::queued_exit())
        }
        Outcome::Signed(signed) => {
            if dev == me {
                crate::config_set("name", &to)?;
                crate::config_set(crate::SIGNED_NAME_MARK, &to)?;
            }
            if json_out {
                ui::json_out(&json!({ "ok": true, "action": "rename", "device": device_id(&dev), "name": to, "hash": hash_id(&signed.hash()) }));
            } else {
                ui::say(&format!("{} {from} is now {to}", ui::paint(ui::Tone::Ok, "ok")));
            }
            Ok(())
        }
    }
}

/// `tunlion unfreeze <device>`.
pub(crate) async fn unfreeze_cmd(device: String, auth: OwnerAuthArgs, json_out: bool, yes: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let c = Ceremony::begin(json_out, yes, &auth)?;
    let dev = resolve_device_as(&device, ps.store(), c.attended())?;
    other_device(&dev, &me, "unfreeze")?;
    let name = label(&dev);
    refuse_by_the_rule(&ps, &me, &dev, filament_peerloop::owner_actions::OwnerVerb::Unfreeze)?;
    let objects: Vec<Object> =
        freezes_of(ps.store(), &dev).into_iter().map(|(h, _)| Object::Unfreeze { freeze: h }).collect();
    c.ask(&Screen {
        entries: vec![
            Entry::Say(format!("Unfreeze {name}? ({})", crate::pending_view::fingerprint(&dev))),
            Entry::Say("  Undo only a freeze you did not make (a stolen device's spite freeze).".into()),
            Entry::Say("  A device you lost stays frozen: remove it instead.".into()),
        ],
        question: "  Unfreeze it?".into(),
        default_yes: false,
    })?;
    match c.finish(&mut ps, &objects, me, &auth, json_out, true).await? {
        Outcome::Challenged => Ok(()),
        Outcome::Queued { added, count, review } => {
            if json_out {
                ui::json_out(&json!({
                    "ok": false, "error": owner_sign::queued_error(), "action": "unfreeze", "device": device_id(&dev), "queued": true,
                    "added": added, "pending": count, "needs_review": review,
                }));
            } else {
                ui::say(&format!("{} unfreeze {name}", ui::paint(ui::Tone::Ok, "ok")));
                ui::say(&format!("  {}", owner_sign::queued_text(added, count)));
            }
            Err(owner_sign::queued_exit())
        }
        Outcome::Signed(signed) => {
            let (still, _, _) = cut_state(&ps, &me, &dev);
            if json_out {
                ui::json_out(&json!({
                    "ok": !still, "action": "unfreeze", "device": device_id(&dev),
                    "hash": hash_id(&signed.hash()), "frozen": still,
                }));
            } else if still {
                ui::say(&format!(
                    "  signed, but {name} is still frozen: a freeze made with a passkey is lifted only with the recovery phrase, and one made with an owner key by owner proof not held on {name}"
                ));
            } else {
                ui::say(&format!("{} {name} is no longer frozen", ui::paint(ui::Tone::Ok, "ok")));
            }
            if still {
                return Err(err(ExitKind::Denied, "the unfreeze did not count"));
            }
            Ok(())
        }
    }
}

/// `tunlion remove <device> [--keep <name>]...`.
pub(crate) async fn remove_cmd(
    device: String,
    keep: Vec<String>,
    auth: OwnerAuthArgs,
    json_out: bool,
    yes: bool,
) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let c = Ceremony::begin_owner_unlock(json_out, yes, &auth)?;
    let dev = resolve_device_as(&device, ps.store(), c.attended())?;
    other_device(&dev, &me, "remove")?;
    refuse_by_the_rule(&ps, &me, &dev, filament_peerloop::owner_actions::OwnerVerb::Remove)?;
    let name = label(&dev);
    let plan = removal_items(&ps, &me, &dev, &keep);
    let mut keeps: Vec<bool> = plan.iter().map(|p| p.keep).collect();
    if c.attended() {
        let mut entries = vec![
            Entry::Say(format!("Remove {name} ({})", crate::pending_view::fingerprint(&dev))),
            Entry::Say("  Removal is permanent. A recovered device comes back only as a new device.".into()),
            Entry::Say(if plan.is_empty() {
                "  It added nothing with an owner key.".into()
            } else {
                "  It added (with its owner key):".into()
            }),
        ];
        let names = crate::pending_view::Names::for_objects(plan.iter().map(|p| &p.item.object), crate::access_target::petname_of);
        let (now, tz) = (now_utc_secs(), crate::pending_view::local_tz());
        let mut asked = Vec::new();
        for (idx, p) in plan.iter().enumerate() {
            let what = crate::pending_view::sentence(&p.item.object, &names, now, &tz);
            if let Some(why) = &p.why_not {
                entries.push(Entry::Say(format!("    {}  {what}  (remove: {why})", owner_sign::short(&p.item.name))));
                continue;
            }
            entries.push(Entry::Ask {
                prompt: format!("    {}  {what}  keep?", owner_sign::short(&p.item.name)),
                default_yes: keeps[idx],
            });
            asked.push(idx);
        }
        // ONE consent: the same question that signs, with the owner key behind
        // the OS gate; no second "sign with this key?" follows.
        let answers = c.ask(&Screen { entries, question: format!("  Remove {name} now?"), default_yes: false })?;
        for (idx, a) in asked.into_iter().zip(answers) {
            keeps[idx] = a;
        }
    }
    let objects = removal_objects(dev, &plan, &keeps);
    let item_json: Vec<_> = plan
        .iter()
        .zip(&keeps)
        .map(|(p, k)| json!({ "name": hash_id(&p.item.name), "summary": describe_object(&p.item.object), "keep": k, "keepable": p.keepable }))
        .collect();
    match c.finish(&mut ps, &objects, me, &auth, json_out, !needs_rank2(&objects)).await? {
        Outcome::Challenged => Ok(()),
        Outcome::Queued { added, count, review } => {
            if json_out {
                ui::json_out(&json!({
                    "ok": false, "error": owner_sign::queued_error(), "action": "remove", "device": device_id(&dev), "queued": true, "items": item_json,
                    "added": added, "pending": count, "needs_review": review,
                }));
            } else {
                ui::say(&format!(
                    "{} remove {name}, keeping {} of {} items it added",
                    ui::paint(ui::Tone::Ok, "ok"),
                    objects.len() - 1,
                    plan.len()
                ));
                ui::say(&format!("  {}", owner_sign::queued_text(added, count)));
            }
            Err(owner_sign::queued_exit())
        }
        Outcome::Signed(signed) => {
            if json_out {
                ui::json_out(&json!({
                    "ok": true, "action": "remove", "device": device_id(&dev), "hash": hash_id(&signed.hash()), "items": item_json,
                }));
            } else {
                ui::say(&format!(
                    "{} {name} is removed; {} item{} it added re-signed",
                    ui::paint(ui::Tone::Ok, "ok"),
                    objects.len() - 1,
                    if objects.len() == 2 { "" } else { "s" }
                ));
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunlion_objects::{Credential, CredKind, Grant, GrantVerb, Grantee, PublicKey, Target, Verb};

    #[test]
    fn only_open_keys_made_on_the_device_are_offered() {
        let k = |id: &str, on: Option<&str>, revoked: bool| AuthKeySummary {
            key_id: id.into(),
            groups: vec!["ci".into()],
            uses: None,
            used: 0,
            devices: vec![],
            expires: u64::MAX,
            ephemeral: false,
            owned: None,
            revoked,
            revoked_at: None,
            expired: false,
            signer_live: true,
            created_by: "c".into(),
            created_on: on.map(str::to_string),
            public: [0; 32],
            used_up_at: None,
        };
        let mac = [3; 32];
        let id = device_id(&mac);
        let keys = vec![k("a", Some(&id), false), k("b", Some(&id), true), k("c", None, false), k("d", Some("ff"), false)];
        let got: Vec<&str> = keys_created_on(&keys, &mac).iter().map(|k| k.key_id.as_str()).collect();
        assert_eq!(got, vec!["a"]);
    }

    /// One confirmation signs the freeze, and the revokes of the join keys only
    /// when the person leaves them ticked; the terminal and the phone both
    /// ask `owner_plan::freeze_objects`.
    #[test]
    fn a_freeze_revokes_its_join_keys_only_when_asked() {
        let key = AuthKeySummary {
            key_id: "ab".repeat(8),
            groups: vec![],
            uses: None,
            used: 0,
            devices: vec![],
            expires: u64::MAX,
            ephemeral: false,
            owned: None,
            revoked: false,
            revoked_at: None,
            expired: false,
            signer_live: true,
            created_by: "c".into(),
            created_on: None,
            public: [0; 32],
            used_up_at: None,
        };
        let dev = [3u8; 32];
        let (kept, none) = filament_peerloop::owner_plan::freeze_objects(dev, &[&key], false, 10);
        assert_eq!(kept, vec![Object::Freeze { device: dev }]);
        assert!(none.is_empty());
        let (all, ids) = filament_peerloop::owner_plan::freeze_objects(dev, &[&key], true, 10);
        assert_eq!(all.len(), 2);
        assert!(matches!(all[1], Object::KeyRevoke { at: 10, .. }));
        assert_eq!(ids, vec![key.key_id.clone()]);
    }
}
