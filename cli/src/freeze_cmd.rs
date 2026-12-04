//! `tunlion freeze`, `tunlion unfreeze` and `tunlion remove`
//! (docs/design-access.md sections 4, 5 and 13). All three need owner proof.
//!
//! - **Freeze** is instant: the frozen device's sessions close everywhere and
//!   nothing its keys sign counts. The screen offers to revoke the auth keys
//!   created on it, in the same confirmation.
//! - **Unfreeze** names the freeze; it exists to undo a thief's spite freeze.
//!   A freeze signed with a passkey or the phrase is final.
//! - **Remove** is permanent. What the device's owner keys added stops
//!   counting with it; the screen offers keep (re-signed in the same
//!   confirmation) or remove for each item.

use std::collections::BTreeMap;

use anyhow::Result;
use filament_peerloop::access_store::{
    AddedItem, PersistentAccessStore, added_by_device, device_id, effective_now, freezes_of, hash_id, now_utc_secs,
};
use filament_peerloop::authkey_access::{AuthKeySummary, list_auth_keys, parse_key_id};
use serde_json::json;
use tunlion_access::Engine;
use tunlion_objects::{DeviceKey, Kind, Object};
use tunlion_owner_proof::OwnerVerifier;

use crate::access_target::{label, resolve_device};
use crate::cli_def::OwnerAuthArgs;
use crate::exit_codes::{ExitKind, err};
use crate::owner_proof::{confirm_yes_no, describe_object, open_initialized_store};
use crate::owner_sign::{self, Mode};
use crate::ui;

/// What the engine says about `dev` now: (frozen, cut at rank 2, cut).
fn cut_state(ps: &PersistentAccessStore, me: &DeviceKey, dev: &DeviceKey) -> (bool, bool, bool) {
    let clock = now_utc_secs();
    let now = effective_now(clock, ps.store(), Some(me), ps.local_state());
    let b = ps.bridge(Some(me), BTreeMap::new(), BTreeMap::new(), Vec::new(), clock);
    let e = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    let id = device_id(dev);
    (e.is_frozen(&id), e.is_cut_at_rank2(&id), !e.device_ok(&id))
}

/// The open auth keys whose record a credential held on `dev` signed. Pure.
pub(crate) fn keys_created_on<'a>(keys: &'a [AuthKeySummary], dev: &DeviceKey) -> Vec<&'a AuthKeySummary> {
    let id = device_id(dev);
    keys.iter().filter(|k| k.created_on.as_deref() == Some(id.as_str()) && !k.revoked && !k.expired).collect()
}

fn other_device(dev: &DeviceKey, me: &DeviceKey, verb: &str) -> Result<()> {
    if dev == me {
        return Err(err(ExitKind::Usage, format!("{verb} names another device; this one cannot {verb} itself")));
    }
    Ok(())
}

fn key_text(k: &AuthKeySummary) -> String {
    format!(
        "{} ({}, {})",
        k.key_id,
        k.groups.join(", "),
        match k.uses {
            Some(n) => format!("{n} use{}", if n == 1 { "" } else { "s" }),
            None => "reusable".into(),
        }
    )
}

/// `tunlion freeze <device> [--keep-keys]`.
pub(crate) async fn freeze_cmd(device: String, keep_keys: bool, auth: OwnerAuthArgs, json_out: bool, yes: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let dev = resolve_device(&device, ps.store())?;
    other_device(&dev, &me, "freeze")?;
    let now = now_utc_secs();
    let all_keys = list_auth_keys(ps.store(), Some(&me), ps.local_state(), now);
    let keys = keys_created_on(&all_keys, &dev);
    let name = label(&dev);
    let mode = owner_sign::mode_here(json_out, yes, &auth)?;
    let mut revoke_keys = !keep_keys;
    if mode == Mode::Sign {
        ui::say(&format!("Freeze {name}? ({})", device_id(&dev)));
        ui::say("  Its sessions close everywhere now, and everything it added stops counting");
        ui::say("  until you decide (keep or remove each one when you remove it).");
        ui::say("  This is final: to use this device again later, you add it back as a new device.");
        if !keys.is_empty() {
            ui::say(&format!(
                "  It created {} auth key{}: {}",
                keys.len(),
                if keys.len() == 1 { "" } else { "s" },
                keys.iter().map(|k| key_text(k)).collect::<Vec<_>>().join("; ")
            ));
            if !keep_keys {
                revoke_keys = confirm_yes_no(
                    &format!("  Revoke {} too? [Y/n]: ", if keys.len() == 1 { "it" } else { "them" }),
                    true,
                )?;
            }
        }
        if !confirm_yes_no(&format!("  Freeze {name} now? [y/N]: "), false)? {
            return Err(err(ExitKind::Usage, "cancelled"));
        }
    }
    let mut objects = vec![Object::Freeze { device: dev }];
    let mut revoked = Vec::new();
    if revoke_keys {
        for k in &keys {
            if let Some(kid) = parse_key_id(&k.key_id) {
                objects.push(Object::KeyRevoke { key_id: kid, at: now });
                revoked.push(k.key_id.clone());
            }
        }
    }
    match mode {
        Mode::Challenge => owner_sign::challenge(&ps, &objects, me, &auth, json_out),
        Mode::Queue => {
            let (added, count, review) = owner_sign::queue(&objects, me)?;
            if json_out {
                ui::json_out(&json!({
                    "ok": true, "action": "freeze", "device": device_id(&dev), "queued": true,
                    "revoke_keys": revoked, "added": added, "pending": count, "needs_review": review,
                }));
            } else {
                ui::say(&format!("{} freeze {name}{}", ui::paint(ui::Tone::Ok, "ok"), revoke_note(&revoked)));
                ui::say(&format!("  {}", owner_sign::queued_text(added, count)));
            }
            Ok(())
        }
        Mode::Sign => {
            let signed = owner_sign::sign_now(&mut ps, &objects, me, &auth).await?;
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
    if keys.is_empty() { String::new() } else { format!(", auth keys revoked: {}", keys.join(", ")) }
}

/// `tunlion enrol <device-key> [--until <when>]`: enrol a device into the
/// mesh with owner proof. The device is named by its full key, as `tunlion
/// join` prints it on that device, so the screen compares exactly what is
/// signed.
pub(crate) async fn enrol_cmd(device: String, until: Option<String>, auth: OwnerAuthArgs, json_out: bool, yes: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let dev = filament_peerloop::access_store::parse_device_id(device.trim()).ok_or_else(|| {
        err(ExitKind::Usage, "name the device by its full key (64 hex characters), as `tunlion join` prints it there")
    })?;
    let until = crate::grant_cmd::grant_until(until.as_deref(), now_utc_secs())?;
    let object = Object::Enrol { device: dev, until };
    let id = device_id(&dev);
    match owner_sign::mode_here(json_out, yes, &auth)? {
        Mode::Challenge => owner_sign::challenge(&ps, &[object], me, &auth, json_out),
        Mode::Queue => {
            let (added, count, review) = owner_sign::queue(&[object], me)?;
            if json_out {
                ui::json_out(&json!({
                    "ok": true, "action": "enrol", "device": id, "queued": true,
                    "added": added, "pending": count, "needs_review": review,
                }));
            } else {
                ui::say(&format!("{} enrol {id}", ui::paint(ui::Tone::Ok, "ok")));
                ui::say(&format!("  {}", owner_sign::queued_text(added, count)));
            }
            Ok(())
        }
        Mode::Sign => {
            ui::say(&format!("Enrol this device into your mesh?\n  {id}"));
            ui::say("  Compare the key with the one `tunlion join` shows on it. It becomes one of your devices.");
            if !confirm_yes_no("  Enrol it? [y/N]: ", false)? {
                return Err(err(ExitKind::Usage, "cancelled"));
            }
            let signed = owner_sign::sign_now(&mut ps, std::slice::from_ref(&object), me, &auth).await?;
            if json_out {
                ui::json_out(&json!({ "ok": true, "action": "enrol", "device": id, "hash": hash_id(&signed.hash()) }));
            } else {
                ui::say(&format!("{} {} is enrolled", ui::paint(ui::Tone::Ok, "ok"), &id[..12]));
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
    let dev = resolve_device(&device, ps.store())?;
    other_device(&dev, &me, "unfreeze")?;
    let name = label(&dev);
    let (frozen, rank2, _) = cut_state(&ps, &me, &dev);
    if rank2 {
        return Err(err(
            ExitKind::Denied,
            format!("{name} was frozen or removed with a passkey or the recovery phrase, which is final: add it back as a new device"),
        ));
    }
    if !frozen {
        return Err(err(ExitKind::Usage, format!("{name} is not frozen")));
    }
    let objects: Vec<Object> =
        freezes_of(ps.store(), &dev).into_iter().map(|(h, _)| Object::Unfreeze { freeze: h }).collect();
    match owner_sign::mode_here(json_out, yes, &auth)? {
        Mode::Challenge => owner_sign::challenge(&ps, &objects, me, &auth, json_out),
        Mode::Queue => {
            let (added, count, review) = owner_sign::queue(&objects, me)?;
            if json_out {
                ui::json_out(&json!({
                    "ok": true, "action": "unfreeze", "device": device_id(&dev), "queued": true,
                    "added": added, "pending": count, "needs_review": review,
                }));
            } else {
                ui::say(&format!("{} unfreeze {name}", ui::paint(ui::Tone::Ok, "ok")));
                ui::say(&format!("  {}", owner_sign::queued_text(added, count)));
            }
            Ok(())
        }
        Mode::Sign => {
            ui::say(&format!("Unfreeze {name}? ({})", device_id(&dev)));
            ui::say("  Undo only a freeze you did not make (a stolen device's spite freeze).");
            ui::say("  A device you lost stays frozen: remove it instead.");
            if !confirm_yes_no("  Unfreeze it? [y/N]: ", false)? {
                return Err(err(ExitKind::Usage, "cancelled"));
            }
            let signed = owner_sign::sign_now(&mut ps, &objects, me, &auth).await?;
            let (still, _, _) = cut_state(&ps, &me, &dev);
            if json_out {
                ui::json_out(&json!({
                    "ok": !still, "action": "unfreeze", "device": device_id(&dev),
                    "hash": hash_id(&signed.hash()), "frozen": still,
                }));
            } else if still {
                ui::say(&format!(
                    "  signed, but {name} is still frozen: a freeze needs owner proof of at least its own rank, not held on {name}"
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

/// Whether an item only narrows access (keeping it is the safe default).
/// Pure.
pub(crate) fn narrows(o: &Object) -> bool {
    matches!(
        o,
        Object::Freeze { .. } | Object::Remove { .. } | Object::KeyRevoke { .. } | Object::Never { .. } | Object::Revoke { .. }
    )
}

/// Whether an item can be re-signed on the removal screen: credentials are
/// never batched, so they are added again on their own. Pure.
pub(crate) fn keepable(o: &Object) -> bool {
    tunlion_owner_proof::batch::batchable(o.kind()).is_ok() && o.kind() != Kind::Batch
}

/// The keep decision for each item: narrowing items keep by default, the
/// rest are removed; `keep` and `drop` name items by a prefix of their name.
/// Pure.
pub(crate) fn plan_keep(items: &[AddedItem], keep: &[String], drop: &[String]) -> Vec<bool> {
    let named = |list: &[String], it: &AddedItem| {
        let n = hash_id(&it.name);
        list.iter().any(|p| !p.trim().is_empty() && n.starts_with(&p.trim().to_ascii_lowercase()))
    };
    items
        .iter()
        .map(|it| keepable(&it.object) && !named(drop, it) && (named(keep, it) || narrows(&it.object)))
        .collect()
}

/// `tunlion remove <device> [--keep <name>]... [--drop <name>]...`.
pub(crate) async fn remove_cmd(
    device: String,
    keep: Vec<String>,
    drop: Vec<String>,
    auth: OwnerAuthArgs,
    json_out: bool,
    yes: bool,
) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let dev = resolve_device(&device, ps.store())?;
    other_device(&dev, &me, "remove")?;
    let name = label(&dev);
    let items = added_by_device(ps.store(), &dev);
    let mut keeps = plan_keep(&items, &keep, &drop);
    let mode = owner_sign::mode_here(json_out, yes, &auth)?;
    if mode == Mode::Sign {
        ui::say(&format!("Remove {name} ({})", device_id(&dev)));
        ui::say("  Removal is permanent. A recovered device comes back only as a new device.");
        if items.is_empty() {
            ui::say("  It added nothing with an owner key.");
        } else {
            ui::say("  It added (with its owner key):");
        }
        for (it, k) in items.iter().zip(keeps.iter_mut()) {
            let what = describe_object(&it.object);
            if !keepable(&it.object) {
                ui::say(&format!("    {}  {what}  (remove; a credential is added again on its own)", owner_sign::short(&it.name)));
                continue;
            }
            let q = format!(
                "    {}  {what}  keep? [{}]: ",
                owner_sign::short(&it.name),
                if *k { "Y/n" } else { "y/N" }
            );
            *k = confirm_yes_no(&q, *k)?;
        }
        if !confirm_yes_no(&format!("  Remove {name} now? [y/N]: "), false)? {
            return Err(err(ExitKind::Usage, "cancelled"));
        }
    }
    let mut objects = vec![Object::Remove { device: dev }];
    for (it, k) in items.iter().zip(&keeps) {
        if *k && !objects.contains(&it.object) {
            objects.push(it.object.clone());
        }
    }
    let item_json: Vec<_> = items
        .iter()
        .zip(&keeps)
        .map(|(it, k)| json!({ "name": hash_id(&it.name), "summary": describe_object(&it.object), "keep": k, "keepable": keepable(&it.object) }))
        .collect();
    match mode {
        Mode::Challenge => owner_sign::challenge(&ps, &objects, me, &auth, json_out),
        Mode::Queue => {
            let (added, count, review) = owner_sign::queue(&objects, me)?;
            if json_out {
                ui::json_out(&json!({
                    "ok": true, "action": "remove", "device": device_id(&dev), "queued": true, "items": item_json,
                    "added": added, "pending": count, "needs_review": review,
                }));
            } else {
                ui::say(&format!(
                    "{} remove {name}, keeping {} of {} items it added",
                    ui::paint(ui::Tone::Ok, "ok"),
                    objects.len() - 1,
                    items.len()
                ));
                ui::say(&format!("  {}", owner_sign::queued_text(added, count)));
            }
            Ok(())
        }
        Mode::Sign => {
            let signed = owner_sign::sign_now(&mut ps, &objects, me, &auth).await?;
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

    fn item(n: u8, object: Object) -> AddedItem {
        AddedItem { name: [n; 32], object, signer: PublicKey::ed25519([9; 32]) }
    }

    #[test]
    fn narrowing_items_keep_by_default_and_the_rest_are_removed() {
        let x1 = item(1, Object::Enrol { device: [1; 32], until: None });
        let fr = item(2, Object::Freeze { device: [2; 32] });
        let gr = item(3, Object::Grant(Grant {
            from: Grantee::Group("laptops".into()),
            verb: GrantVerb::Use(Verb::Shell),
            target: Target::Group("servers".into()),
            until: None,
        }));
        let cred = item(4, Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519([4; 32]), label: "x".into(), held_on: None },
        });
        let items = vec![x1, fr, gr, cred];
        assert_eq!(plan_keep(&items, &[], &[]), vec![false, true, false, false]);
        // keep the rule by name, drop the freeze by name; a credential is never kept here
        let keep = vec![hex::encode([3u8; 4])];
        let drop = vec![hex::encode([2u8; 4])];
        assert_eq!(plan_keep(&items, &keep, &drop), vec![false, false, true, false]);
        assert_eq!(plan_keep(&items, &[hex::encode([4u8; 4])], &[]), vec![false, true, false, false]);
    }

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
            revoked,
            revoked_at: None,
            expired: false,
            signer_live: true,
            created_by: "c".into(),
            created_on: on.map(str::to_string),
        };
        let mac = [3; 32];
        let id = device_id(&mac);
        let keys = vec![k("a", Some(&id), false), k("b", Some(&id), true), k("c", None, false), k("d", Some("ff"), false)];
        let got: Vec<&str> = keys_created_on(&keys, &mac).iter().map(|k| k.key_id.as_str()).collect();
        assert_eq!(got, vec!["a"]);
    }
}
