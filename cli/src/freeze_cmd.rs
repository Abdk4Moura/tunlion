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
use filament_peerloop::authkey_access::{AuthKeySummary, list_auth_keys, parse_key_id};
use serde_json::json;
use tunlion_access::Engine;
use tunlion_objects::{DeviceKey, Kind, Object, Store};
use tunlion_owner_proof::OwnerVerifier;

use crate::access_target::{label, resolve_device_as};
use crate::cli_def::OwnerAuthArgs;
use crate::exit_codes::{ExitKind, err};
use crate::owner_proof::{confirm_yes_no, describe_object, open_initialized_store};
use crate::owner_sign::{self, Mode};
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

/// The open join keys whose record a credential held on `dev` signed. Pure.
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
    let mode = owner_sign::mode_here(json_out, yes, &auth)?;
    let dev = resolve_device_as(&device, ps.store(), mode == Mode::Sign)?;
    other_device(&dev, &me, "freeze")?;
    let now = now_utc_secs();
    let all_keys = list_auth_keys(ps.store(), Some(&me), ps.local_state(), now);
    let keys = keys_created_on(&all_keys, &dev);
    let name = label(&dev);
    let mut revoke_keys = true;
    if mode == Mode::Sign {
        ui::say(&format!("Freeze {name}? ({})", crate::pending_view::fingerprint(&dev)));
        ui::say("  Its sessions close everywhere now, and everything it added stops counting");
        ui::say("  until you decide (keep or remove each one when you remove it).");
        ui::say("  This is final: to use this device again later, you add it back as a new device.");
        if !keys.is_empty() {
            ui::say(&format!(
                "  It created {} join key{}: {}",
                keys.len(),
                if keys.len() == 1 { "" } else { "s" },
                keys.iter().map(|k| key_text(k)).collect::<Vec<_>>().join("; ")
            ));
            revoke_keys = confirm_yes_no(
                &format!("  Revoke {} too? [Y/n]: ", if keys.len() == 1 { "it" } else { "them" }),
                true,
            )?;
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
                    "ok": false, "error": owner_sign::queued_error(), "action": "freeze", "device": device_id(&dev), "queued": true,
                    "revoke_keys": revoked, "added": added, "pending": count, "needs_review": review,
                }));
            } else {
                ui::say(&format!("{} freeze {name}{}", ui::paint(ui::Tone::Ok, "ok"), revoke_note(&revoked)));
                ui::say(&format!("  {}", owner_sign::queued_text(added, count)));
            }
            Err(owner_sign::queued_exit())
        }
        Mode::Sign => {
            let signed = owner_sign::sign_now(&mut ps, &objects, me, &auth, true).await?;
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

/// How the device on the enrol screen came to be named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnrolFrom {
    /// Named at `tunlion enrol`: its key is compared with the one it shows.
    Named,
    /// It joined just now as the owner's own device (`add --for device`, by
    /// code or invitation), which already proved its key.
    Invited,
}

/// The enrol screen: what owner proof signs, by name and a fingerprint long
/// enough to compare with the one `tunlion join` shows. One screen for
/// `enrol` and for adding your own device, so both read the same.
pub(crate) fn enrol_screen(name: &str, dev: &DeviceKey, from: EnrolFrom) {
    ui::say(&format!("Enrol this device into your mesh?\n  {name}  ({})", crate::pending_view::fingerprint_long(dev)));
    ui::say(match from {
        EnrolFrom::Named => "  Compare the key with the one `tunlion join` shows on it. It becomes one of your devices.",
        EnrolFrom::Invited => "  It joined just now. Your owner proof makes it a member of your mesh.",
    });
}

/// `tunlion enrol <device> [--until <when>]`: enrol a device into the mesh
/// with owner proof. The device is named the way `grant` and `freeze` name
/// one: a name this device gave it, its full key (as `tunlion join` prints it
/// there), or, with a person at the prompt, a unique key prefix; an ambiguous
/// prefix is refused with the candidates listed by name. The screen shows the
/// full key next to the name, so what is signed is compared exactly.
pub(crate) async fn enrol_cmd(device: String, until: Option<String>, auth: OwnerAuthArgs, json_out: bool, yes: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let mode = owner_sign::mode_here(json_out, yes, &auth)?;
    let dev = crate::access_target::resolve_device_as(&device, ps.store(), mode == Mode::Sign)?;
    let until = crate::grant_cmd::grant_until(until.as_deref(), now_utc_secs())?;
    let object = Object::Enrol { device: dev, until, name: None };
    let id = device_id(&dev);
    let name = crate::access_target::label(&dev);
    match mode {
        Mode::Challenge => owner_sign::challenge(&ps, &[object], me, &auth, json_out),
        Mode::Queue => {
            let (added, count, review) = owner_sign::queue(&[object], me)?;
            if json_out {
                ui::json_out(&json!({
                    "ok": false, "error": owner_sign::queued_error(), "action": "enrol", "device": id, "queued": true,
                    "added": added, "pending": count, "needs_review": review,
                }));
            } else {
                ui::say(&format!("{} enrol {name} ({})", ui::paint(ui::Tone::Ok, "ok"), crate::pending_view::fingerprint(&dev)));
                if added == 0 {
                    ui::say(&format!(
                        "  {name} was already queued for enrolment; one entry is kept, with the shorter time limit."
                    ));
                }
                ui::say(&format!("  {}", owner_sign::queued_text(added, count)));
            }
            Err(owner_sign::queued_exit())
        }
        Mode::Sign => {
            enrol_screen(&name, &dev, EnrolFrom::Named);
            ui::say(&format!(
                "  It stays one of your devices {}.",
                crate::pending_view::until_words(until, now_utc_secs(), &crate::pending_view::local_tz())
            ));
            if !confirm_yes_no("  Enrol it? [y/N]: ", false)? {
                return Err(err(ExitKind::Usage, "cancelled"));
            }
            let signed = owner_sign::sign_now(&mut ps, std::slice::from_ref(&object), me, &auth, true).await?;
            if json_out {
                ui::json_out(&json!({ "ok": true, "action": "enrol", "device": id, "hash": hash_id(&signed.hash()) }));
            } else {
                ui::say(&format!("{} {name} is enrolled", ui::paint(ui::Tone::Ok, "ok")));
            }
            Ok(())
        }
    }
}

/// The `Rename` the owner signs: `want` cleaned to a label, made distinct from
/// every other device's name. None when no usable name is left. Pure over `taken`.
pub(crate) fn rename_object(
    taken: &std::collections::BTreeMap<[u8; 32], String>,
    device: [u8; 32],
    want: &str,
    at: u64,
) -> Option<Object> {
    let name = filament_peerloop::access_store::unique_device_name(taken, &device, &crate::device_names::user_label(want)?);
    Some(Object::Rename { device, name, at })
}

/// Whether `name` is a device of the owner's mesh (enrolled, or named by an
/// owner object): its name is the owner's to change, by a signed `Rename`. A
/// pairing record that is no member keeps a local alias. Reads the one resolver.
pub(crate) fn names_an_enrolled_device(name: &str) -> bool {
    let given = crate::device_names::given_names_here();
    let key = crate::device_names::key_named(&crate::device_names::known_devices(), &given, name);
    let me = crate::overlay::overlay_pubkey_bytes().ok();
    key.is_some_and(|k| given.contains_key(&k) || Some(k) == me || crate::device_names::enrolled_members_here().contains(&k))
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
    let config_dir = crate::settings::config_dir();
    if let Some(why) = not_the_owner_says(&config_dir) {
        return Err(err(ExitKind::Denied, why));
    }
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let mode = owner_sign::mode_here(json_out, yes, &auth)?;
    let dev = crate::access_target::resolve_device_as(&device, ps.store(), mode == Mode::Sign)?;
    let taken: std::collections::BTreeMap<[u8; 32], String> = crate::device_names::given_names_here().into_iter().collect();
    let Some(object) = rename_object(&taken, dev, &new_name, now_utc_secs()) else {
        return Err(err(ExitKind::Usage, format!("'{new_name}' leaves no usable name (letters, digits and dashes)")));
    };
    let Object::Rename { name: to, .. } = object.clone() else { unreachable!() };
    let from = crate::access_target::label(&dev);
    match mode {
        Mode::Challenge => owner_sign::challenge(&ps, &[object], me, &auth, json_out),
        Mode::Queue => {
            let (added, count, review) = owner_sign::queue(&[object], me)?;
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
        Mode::Sign => {
            ui::say(&format!("Rename {from} ({}) to {to}.", crate::pending_view::fingerprint_long(&dev)));
            if !confirm_yes_no("  Rename it? [y/N]: ", false)? {
                return Err(err(ExitKind::Usage, "cancelled"));
            }
            let signed = owner_sign::sign_now(&mut ps, std::slice::from_ref(&object), me, &auth, true).await?;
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
    let mode = owner_sign::mode_here(json_out, yes, &auth)?;
    let dev = resolve_device_as(&device, ps.store(), mode == Mode::Sign)?;
    other_device(&dev, &me, "unfreeze")?;
    let name = label(&dev);
    let (frozen, final_cut, _) = cut_state(&ps, &me, &dev);
    if final_cut {
        return Err(err(
            ExitKind::Denied,
            format!("{name} was frozen with the recovery phrase (nothing lifts that), or removed: add it back as a new device"),
        ));
    }
    if !frozen {
        return Err(err(ExitKind::Usage, format!("{name} is not frozen")));
    }
    let objects: Vec<Object> =
        freezes_of(ps.store(), &dev).into_iter().map(|(h, _)| Object::Unfreeze { freeze: h }).collect();
    match mode {
        Mode::Challenge => owner_sign::challenge(&ps, &objects, me, &auth, json_out),
        Mode::Queue => {
            let (added, count, review) = owner_sign::queue(&objects, me)?;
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
        Mode::Sign => {
            ui::say(&format!("Unfreeze {name}? ({})", crate::pending_view::fingerprint(&dev)));
            ui::say("  Undo only a freeze you did not make (a stolen device's spite freeze).");
            ui::say("  A device you lost stays frozen: remove it instead.");
            if !confirm_yes_no("  Unfreeze it? [y/N]: ", false)? {
                return Err(err(ExitKind::Usage, "cancelled"));
            }
            let signed = owner_sign::sign_now(&mut ps, &objects, me, &auth, true).await?;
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

/// Whether keeping an item is offered as the default: only a freeze or a
/// removal (design section 4), and never one of the confirming device or of
/// a device holding a live owner credential (that would redo a thief's spite
/// freeze of your own devices). Pure.
pub(crate) fn default_keep(o: &Object, protected: &BTreeSet<DeviceKey>) -> bool {
    match o {
        Object::Freeze { device } | Object::Remove { device } => !protected.contains(device),
        _ => false,
    }
}

/// Whether an item can be re-signed on the removal screen. Credentials are
/// never batched (added again on their own), and a join key's secret was on
/// the removed device, so it is made again rather than kept. Pure.
pub(crate) fn keepable(o: &Object) -> bool {
    tunlion_owner_proof::batch::batchable(o.kind()).is_ok() && !matches!(o.kind(), Kind::Batch | Kind::AuthKey)
}

/// Whether an item was already undone, so removal never offers it: a freeze
/// an unfreeze names, a grant a revoke names, or a revoke or an unfreeze
/// whose object the store does not hold. Pure.
pub(crate) fn undone(store: &Store, it: &AddedItem) -> bool {
    let names_it = |want: Kind| {
        store.iter().any(|(_, s)| {
            let hit = |o: &Object| match (o, want) {
                (Object::Unfreeze { freeze }, Kind::Unfreeze) => *freeze == it.name,
                (Object::Revoke { grant }, Kind::Revoke) => *grant == it.name,
                _ => false,
            };
            match &s.object {
                Object::Batch { items } => items.iter().any(|i| hit(&i.object)),
                o => hit(o),
            }
        })
    };
    match &it.object {
        Object::Freeze { .. } => names_it(Kind::Unfreeze),
        Object::Grant(_) => names_it(Kind::Revoke),
        Object::Revoke { grant: h } | Object::Unfreeze { freeze: h } => store.named(h).is_none(),
        _ => false,
    }
}

/// The keep decision for each item. With a person at the prompt the default
/// is [`default_keep`] (the person then answers for each item); without
/// one, only what `keep` names is kept. `keep` names items by a prefix of
/// their name. Pure.
pub(crate) fn plan_keep(
    items: &[AddedItem],
    keep: &[String],
    protected: &BTreeSet<DeviceKey>,
    prompted: bool,
) -> Vec<bool> {
    let named = |list: &[String], it: &AddedItem| {
        let n = hash_id(&it.name);
        list.iter().any(|p| !p.trim().is_empty() && n.starts_with(&p.trim().to_ascii_lowercase()))
    };
    items
        .iter()
        .map(|it| {
            keepable(&it.object) && (named(keep, it) || (prompted && default_keep(&it.object, protected)))
        })
        .collect()
}

/// Whether re-signing `objects` needs rank-2 owner proof: a kept freeze or
/// removal is re-signed at rank 2 or more, so it does not lapse with a
/// rank-1 key (design section 4). `objects[0]` is the removal itself. Pure.
pub(crate) fn needs_rank2(objects: &[Object]) -> bool {
    objects.iter().skip(1).any(|o| matches!(o, Object::Freeze { .. } | Object::Remove { .. }))
}

/// This device and every device holding a live owner credential.
fn protected_devices(ps: &PersistentAccessStore, me: &DeviceKey) -> BTreeSet<DeviceKey> {
    let clock = now_utc_secs();
    let now = effective_now(clock, ps.store(), Some(me), ps.local_state());
    let b = ps.bridge(Some(me), BTreeMap::new(), BTreeMap::new(), Vec::new(), clock);
    let e = b.engine(now);
    let mut out: BTreeSet<DeviceKey> = ps
        .store()
        .iter()
        .filter_map(|(_, s)| match &s.object {
            // the holder its deciding declarations name, while it is live
            Object::Genesis { cred } | Object::CredAdd { cred } => cred.held_on.filter(|d| {
                let (live, declared) = e.credential(&filament_peerloop::access_store::cred_id(&cred.key));
                live && declared.and_then(|(_, h)| h) == Some(device_id(d))
            }),
            _ => None,
        })
        .collect();
    out.insert(*me);
    out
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
    let mode = owner_sign::mode_here(json_out, yes, &auth)?;
    let dev = resolve_device_as(&device, ps.store(), mode == Mode::Sign)?;
    other_device(&dev, &me, "remove")?;
    let name = label(&dev);
    let items: Vec<AddedItem> =
        added_by_device(ps.store(), &dev).into_iter().filter(|it| !undone(ps.store(), it)).collect();
    let protected = protected_devices(&ps, &me);
    let mut keeps = plan_keep(&items, &keep, &protected, mode == Mode::Sign);
    if mode == Mode::Sign {
        ui::say(&format!("Remove {name} ({})", crate::pending_view::fingerprint(&dev)));
        ui::say("  Removal is permanent. A recovered device comes back only as a new device.");
        if items.is_empty() {
            ui::say("  It added nothing with an owner key.");
        } else {
            ui::say("  It added (with its owner key):");
        }
        let names = crate::pending_view::Names::for_objects(items.iter().map(|it| &it.object), crate::access_target::petname_of);
        let (now, tz) = (now_utc_secs(), crate::pending_view::local_tz());
        for (it, k) in items.iter().zip(keeps.iter_mut()) {
            let what = crate::pending_view::sentence(&it.object, &names, now, &tz);
            if !keepable(&it.object) {
                let why = match &it.object {
                    Object::CredAdd { cred } => {
                        let resting = ps.store().iter().filter(|(_, x)| x.signer == cred.key).count();
                        format!("a credential, added again on its own; {resting} object(s) signed with it stop counting")
                    }
                    Object::AuthKey { .. } => "a join key, made again rather than kept".to_string(),
                    _ => "cannot be re-signed here".to_string(),
                };
                ui::say(&format!("    {}  {what}  (remove: {why})", owner_sign::short(&it.name)));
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
                    "ok": false, "error": owner_sign::queued_error(), "action": "remove", "device": device_id(&dev), "queued": true, "items": item_json,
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
            Err(owner_sign::queued_exit())
        }
        Mode::Sign => {
            let signed = owner_sign::sign_now(&mut ps, &objects, me, &auth, !needs_rank2(&objects)).await?;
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
    fn only_freezes_and_removals_of_other_devices_keep_by_default_and_only_with_a_person() {
        let me = [7; 32];
        let x1 = item(1, Object::Enrol { device: [1; 32], until: None, name: None });
        let fr = item(2, Object::Freeze { device: [2; 32] });
        let gr = item(3, Object::Grant(Grant {
            intro: None,
            from: Grantee::Group("laptops".into()),
            verb: GrantVerb::Use(Verb::Shell),
            target: Target::Group("servers".into()),
            until: None,
        }));
        let cred = item(4, Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519([4; 32]), label: "x".into(), held_on: None },
        });
        let spite = item(5, Object::Remove { device: me });
        let kr = item(6, Object::KeyRevoke { key_id: [6; 8], at: 1 });
        let ak = item(8, Object::AuthKey {
            key_id: [8; 8], public: [8; 32], groups: vec!["ci".into()], uses: None, expires: 9, ephemeral: false,
        });
        let items = vec![x1, fr, gr, cred, spite, kr, ak];
        let protected: BTreeSet<DeviceKey> = [me].into();
        // a person at the prompt: only the freeze of another device is pre-ticked
        assert_eq!(plan_keep(&items, &[], &protected, true), vec![false, true, false, false, false, false, false]);
        // no person: nothing is kept unless named
        assert_eq!(plan_keep(&items, &[], &protected, false), vec![false; 7]);
        // named: the rule is kept; a credential or a join key never
        let keep = vec![hex::encode([3u8; 4]), hex::encode([4u8; 4]), hex::encode([8u8; 4])];
        assert_eq!(plan_keep(&items, &keep, &protected, false), vec![false, false, true, false, false, false, false]);
    }

    #[test]
    fn a_kept_freeze_or_removal_needs_rank2() {
        let rm = Object::Remove { device: [1; 32] };
        assert!(!needs_rank2(std::slice::from_ref(&rm)));
        assert!(!needs_rank2(&[rm.clone(), Object::Enrol { device: [2; 32], until: None, name: None }]));
        assert!(needs_rank2(&[rm.clone(), Object::Freeze { device: [2; 32] }]));
        assert!(needs_rank2(&[rm, Object::Remove { device: [3; 32] }]));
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
            public: [0; 32],
            used_up_at: None,
        };
        let mac = [3; 32];
        let id = device_id(&mac);
        let keys = vec![k("a", Some(&id), false), k("b", Some(&id), true), k("c", None, false), k("d", Some("ff"), false)];
        let got: Vec<&str> = keys_created_on(&keys, &mac).iter().map(|k| k.key_id.as_str()).collect();
        assert_eq!(got, vec!["a"]);
    }
}
