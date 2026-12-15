//! An owner action for a client with no terminal: the same ceremony the
//! command line runs (`cli/src/owner_ceremony.rs`), asked of the core in two
//! calls, with every sentence and every default from the shared plan
//! (`filament_peerloop::owner_plan`, `owner_words`).
//!
//! 1. [`begin`]: the request comes in, the screen goes out (title, lines, the
//!    items with their defaults, the one question).
//! 2. [`answer`]: the person's choices come in (which items to keep, and the
//!    one consent); the core signs with the owner key behind the OS gate and
//!    records it, or says why it did not.
//!
//! The request is passed back with the answer and the plan is made again from
//! the store, so nothing is held between the calls and a screen that went
//! stale (the store moved) is a refusal, never a different signature.

use std::path::Path;

use filament_peerloop::access_store::{device_id, hash_id, now_utc_secs, PersistentAccessStore};
use filament_peerloop::owner_plan::{removal_items, removal_objects, PlanItem};
use filament_peerloop::owner_words::{offset_minutes, sentence, Names};
use tunlion_objects::{BatchItem, DeviceKey, Kind, Object};

use crate::owner_key::{self, OwnerSigner};
use crate::CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OwnerActionKind {
    Remove,
    Unfreeze,
    Rename,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerActionRequest {
    pub kind: OwnerActionKind,
    /// The device the action is about: its 64-hex key.
    pub device_key: String,
    /// The new name, for a rename.
    pub new_name: Option<String>,
}

/// One choice on the screen: keep this item the removed device added.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerActionItem {
    /// What the answer names it by.
    pub id: String,
    pub text: String,
    /// False: it goes with the device, `why_not` says what happens instead.
    pub keepable: bool,
    /// Whether the screen starts with it kept.
    pub keep: bool,
    pub why_not: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerActionScreen {
    pub title: String,
    pub lines: Vec<String>,
    pub items: Vec<OwnerActionItem>,
    /// The one consent. The answer is yes or no to exactly this.
    pub question: String,
    pub default_yes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerActionDone {
    /// What happened, in the words the screen uses.
    pub lines: Vec<String>,
    pub object_hash: String,
}

struct Plan {
    me: DeviceKey,
    device: DeviceKey,
    name: String,
    objects_for: Box<dyn Fn(&[bool]) -> Vec<Object>>,
    items: Vec<PlanItem>,
    screen: OwnerActionScreen,
}

fn parse_key(hex_key: &str) -> Result<DeviceKey, CoreError> {
    hex::decode(hex_key.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| CoreError::Usage("the device key must be 64 hex characters".into()))
}

fn plan(dir: &Path, utc_offset_minutes: i32, req: &OwnerActionRequest) -> Result<Plan, CoreError> {
    let device = parse_key(&req.device_key)?;
    let me = owner_key::self_device_key(dir).ok_or_else(|| CoreError::Identity("this phone has no device key yet".into()))?;
    if device == me {
        return Err(CoreError::Usage("this phone cannot do that to itself".into()));
    }
    let ps = owner_key::open_rooted_store(dir)?
        .ok_or_else(|| CoreError::Refused("this phone is not one of your devices yet".into()))?;
    let name = owner_key::record_name(dir, &device).unwrap_or_else(|| "a device".into());
    let shown = format!("{name} ({})", &device_id(&device)[..8]);
    let tz = offset_minutes(utc_offset_minutes);
    let now = now_utc_secs();
    match req.kind {
        OwnerActionKind::Remove => {
            let items = removal_items(&ps, &me, &device, &[], true);
            let names = Names::for_objects(items.iter().map(|p| &p.item.object), |dk| owner_key::record_name(dir, dk));
            let rows: Vec<OwnerActionItem> = items
                .iter()
                .map(|p| OwnerActionItem {
                    id: hash_id(&p.item.name),
                    text: sentence(&p.item.object, &names, now, &tz),
                    keepable: p.keepable,
                    keep: p.keep,
                    why_not: p.why_not.clone(),
                })
                .collect();
            let lines = vec![
                "Removal is permanent. A recovered device comes back only as a new device.".to_string(),
                if rows.is_empty() {
                    "It added nothing with an owner key.".to_string()
                } else {
                    "It added (with its owner key):".to_string()
                },
            ];
            let screen = OwnerActionScreen {
                title: format!("Remove {shown}"),
                lines,
                items: rows,
                question: format!("Remove {name} now?"),
                default_yes: false,
            };
            let for_items = items.clone();
            Ok(Plan {
                me,
                device,
                name,
                objects_for: Box::new(move |keeps| removal_objects(device, &for_items, keeps)),
                items,
                screen,
            })
        }
        OwnerActionKind::Unfreeze => {
            let frozen: Vec<Object> = filament_peerloop::access_store::freezes_of(ps.store(), &device)
                .into_iter()
                .map(|(h, _)| Object::Unfreeze { freeze: h })
                .collect();
            if frozen.is_empty() {
                return Err(CoreError::Refused(format!("{name} is not frozen")));
            }
            let screen = OwnerActionScreen {
                title: format!("Unfreeze {shown}"),
                lines: vec![
                    "Undo only a freeze you did not make (a stolen device's spite freeze).".into(),
                    "A device you lost stays frozen: remove it instead.".into(),
                ],
                items: Vec::new(),
                question: "Unfreeze it?".into(),
                default_yes: false,
            };
            Ok(Plan { me, device, name, objects_for: Box::new(move |_| frozen.clone()), items: Vec::new(), screen })
        }
        OwnerActionKind::Rename => {
            let want = req.new_name.clone().unwrap_or_default();
            let taken: std::collections::BTreeMap<[u8; 32], String> =
                filament_peerloop::access_store::owner_given_names(ps.store(), Some(&me), ps.local_state(), now)
                    .into_iter()
                    .collect();
            let object = filament_peerloop::owner_plan::rename_object(&taken, device, &want, now)
                .ok_or_else(|| CoreError::Usage(format!("'{want}' leaves no usable name (letters, digits and dashes)")))?;
            let Object::Rename { name: to, .. } = &object else { unreachable!("rename_object makes a Rename") };
            let screen = OwnerActionScreen {
                title: format!("Rename {shown} to {to}"),
                lines: Vec::new(),
                items: Vec::new(),
                question: "Rename it?".into(),
                default_yes: false,
            };
            Ok(Plan { me, device, name, objects_for: Box::new(move |_| vec![object.clone()]), items: Vec::new(), screen })
        }
    }
}

/// The screen for `req`. Reads only; signs nothing.
pub(crate) fn begin(dir: &Path, utc_offset_minutes: i32, req: &OwnerActionRequest) -> Result<OwnerActionScreen, CoreError> {
    Ok(plan(dir, utc_offset_minutes, req)?.screen)
}

/// The person's answer: `keep` names the items kept (by `OwnerActionItem::id`),
/// `consent` is the one yes. Signs with the chip key through `signer` (its
/// biometric prompt names the action) and records it. A "no" signs nothing.
pub(crate) fn answer(
    dir: &Path,
    utc_offset_minutes: i32,
    req: &OwnerActionRequest,
    keep: &[String],
    consent: bool,
    signer: &dyn OwnerSigner,
) -> Result<OwnerActionDone, CoreError> {
    if !consent {
        return Err(CoreError::Refused("cancelled".into()));
    }
    let p = plan(dir, utc_offset_minutes, req)?;
    for k in keep {
        match p.items.iter().find(|i| hash_id(&i.item.name) == *k) {
            Some(i) if i.keepable => {}
            Some(_) => return Err(CoreError::Usage(format!("{k} cannot be kept: it goes with the device"))),
            None => return Err(CoreError::Refused("the screen is out of date: an item it named is gone".into())),
        }
    }
    let keeps: Vec<bool> = p.items.iter().map(|i| keep.contains(&hash_id(&i.item.name))).collect();
    let objects = (p.objects_for)(&keeps);
    let object = match objects.as_slice() {
        [one] => one.clone(),
        many => {
            let items: Vec<BatchItem> = many.iter().map(|o| BatchItem { queued_by: p.me, object: o.clone() }).collect();
            tunlion_owner_proof::batch::batch(&items).map_err(|e| CoreError::Refused(e.to_string()))?
        }
    };
    let label_dir = dir.to_path_buf();
    let label = move |d: &DeviceKey| Some(owner_key::device_label(&label_dir, d));
    let signed = owner_key::sign_owner_action(dir, object, signer, &label)?;
    let mut ps = owner_key::open_rooted_store(dir)?
        .ok_or_else(|| CoreError::Refused("this phone is not one of your devices yet".into()))?;
    ps.reload_incremental().map_err(|e| CoreError::Engine(e.to_string()))?;
    ps.insert_signed(&signed).map_err(|e| CoreError::Refused(format!("it was not recorded: {e}")))?;
    let lines = match req.kind {
        OwnerActionKind::Remove => {
            let kept = objects.len() - 1;
            vec![format!("{} is removed; {kept} item{} it added re-signed", p.name, if kept == 1 { "" } else { "s" })]
        }
        OwnerActionKind::Unfreeze => vec![format!("{} is no longer frozen", p.name)],
        OwnerActionKind::Rename => vec![format!("{} is renamed", p.name)],
    };
    let _ = (p.device, Kind::Batch);
    Ok(OwnerActionDone { lines, object_hash: hash_id(&signed.hash()) })
}
