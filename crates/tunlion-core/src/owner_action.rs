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
use filament_peerloop::authkey_access::list_auth_keys;
use filament_peerloop::owner_plan::{
    find_grant, freeze_objects, grant_object, grant_refusal, keys_created_on, removal_items, removal_objects, revoke_refusal, use_verb,
};
use filament_peerloop::owner_words::{offset_minutes, sentence, Names};
use tunlion_objects::{BatchItem, DeviceKey, GrantVerb, Grantee, Object, Target};

use crate::owner_key::{self, OwnerSigner};
use crate::CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OwnerActionKind {
    Remove,
    Unfreeze,
    Rename,
    /// Freeze a device now; the screen offers to revoke the join keys created
    /// on it in the same confirmation.
    Freeze,
    /// Revoke one grant, named by `grant`.
    Revoke,
    /// Switch a verb off on a device for everyone, named by `verb`.
    Never,
    /// Let one device use a verb on another: `grantee_key`, `verb`,
    /// `device_key` (the device it is on), `until`. Both devices must be
    /// members; a grant to anything else is refused here.
    Grant,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerActionRequest {
    pub kind: OwnerActionKind,
    /// The device the action is about: its 64-hex key. Unused by a revoke.
    pub device_key: String,
    /// The new name, for a rename.
    pub new_name: Option<String>,
    /// The grant to revoke: the start of its name as `grants` lists it (at
    /// least 6 hex characters), for a revoke.
    pub grant: Option<String>,
    /// `files`, `folders` or `shell` for a never; those or `connect` for a grant.
    pub verb: Option<String>,
    /// The device a grant is from: its 64-hex key.
    pub grantee_key: Option<String>,
    /// When a grant ends, in Unix seconds; none: no end.
    pub until: Option<u64>,
}

/// One choice on the screen. Ticked means: for a removal, keep the item the
/// removed device added (re-signed); for a freeze, revoke the join keys it
/// created too.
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

/// One grant this owner signed, as a list shows it: what `Revoke` is given
/// (`id`), the sentence, who and what and which verb, its end, and whether it
/// counts. The same rows `tunlion grants` lists (`owner_plan::grant_view`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerGrant {
    /// The grant's name (64 hex): pass it as `OwnerActionRequest::grant`.
    pub id: String,
    pub sentence: String,
    pub grantee: String,
    pub target: String,
    /// The target device's key (64 hex) when the grant is on one device: how a client picks the grants of a device.
    pub target_key: Option<String>,
    /// `files`, `folders`, `shell`, `connect` or `route:<cidr>`.
    pub verb: String,
    /// Its own end in Unix seconds; none: until revoked.
    pub until: Option<u64>,
    /// `counts`, `revoked`, `ended`, `device cut` or `signer cut`.
    pub state: String,
    /// In force now; only these are worth offering a revoke for.
    pub counts: bool,
    pub signed_by_this_device: bool,
}

/// Every grant in the mesh, newest information first as the store orders them,
/// each with the sentence the screens use. Reads only.
pub(crate) fn grants(dir: &Path, utc_offset_minutes: i32) -> Result<Vec<OwnerGrant>, CoreError> {
    let me = owner_key::self_device_key(dir).ok_or_else(|| CoreError::Identity("this phone has no device key yet".into()))?;
    let ps = owner_key::open_rooted_store(dir)?
        .ok_or_else(|| CoreError::Refused("this phone is not one of your devices yet".into()))?;
    let now = now_utc_secs();
    let tz = offset_minutes(utc_offset_minutes);
    let rows = filament_peerloop::access_store::grant_rows(ps.store(), Some(&me), ps.local_state(), now);
    let objects: Vec<Object> = rows.iter().map(|r| Object::Grant(r.grant.clone())).collect();
    let names = Names::for_objects(objects.iter(), |dk| owner_key::record_name(dir, dk));
    Ok(rows
        .iter()
        .map(|r| {
            let v = filament_peerloop::owner_plan::grant_view(r, &me, &names, now, &tz);
            OwnerGrant {
                id: v.id,
                sentence: v.sentence,
                grantee: v.grantee,
                target: v.target,
                target_key: v.target_key,
                verb: v.verb,
                until: v.until,
                state: v.state.to_string(),
                counts: v.counts,
                signed_by_this_device: v.signed_by_this_device,
            }
        })
        .collect())
}

struct Plan {
    me: DeviceKey,
    objects_for: Box<dyn Fn(&[bool]) -> Vec<Object>>,
    /// Each item's id and whether it can be ticked, in screen order.
    items: Vec<(String, bool)>,
    screen: OwnerActionScreen,
    /// What the done screen says, given how many of the items were ticked.
    done: Box<dyn Fn(usize) -> String>,
}

fn parse_key(hex_key: &str) -> Result<DeviceKey, CoreError> {
    hex::decode(hex_key.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| CoreError::Usage("the device key must be 64 hex characters".into()))
}

fn verb_of(kind: OwnerActionKind) -> Option<filament_peerloop::owner_actions::OwnerVerb> {
    use filament_peerloop::owner_actions::OwnerVerb as V;
    match kind {
        OwnerActionKind::Rename => Some(V::Rename),
        OwnerActionKind::Freeze => Some(V::Freeze),
        OwnerActionKind::Unfreeze => Some(V::Unfreeze),
        OwnerActionKind::Remove => Some(V::Remove),
        _ => None,
    }
}

/// The owner actions that apply to the device with `device_key`, in the order a
/// page lists them: the shared rule (`filament_peerloop::owner_actions`), which
/// `begin` refuses by too. Empty for this phone itself.
pub(crate) fn applicable(dir: &Path, device_key: &str) -> Result<Vec<OwnerActionKind>, CoreError> {
    use filament_peerloop::owner_actions::OwnerVerb as V;
    let me = owner_key::self_device_key(dir).ok_or_else(|| CoreError::Identity("this phone has no device key yet".into()))?;
    let ps = owner_key::open_rooted_store(dir)?
        .ok_or_else(|| CoreError::Refused("this phone is not one of your devices yet".into()))?;
    let device = parse_key(device_key)?;
    Ok(filament_peerloop::owner_actions::applicable(&ps, &me, &device, now_utc_secs())
        .into_iter()
        .map(|v| match v {
            V::Rename => OwnerActionKind::Rename,
            V::Freeze => OwnerActionKind::Freeze,
            V::Unfreeze => OwnerActionKind::Unfreeze,
            V::Remove => OwnerActionKind::Remove,
        })
        .collect())
}

fn plan(dir: &Path, utc_offset_minutes: i32, req: &OwnerActionRequest) -> Result<Plan, CoreError> {
    let me = owner_key::self_device_key(dir).ok_or_else(|| CoreError::Identity("this phone has no device key yet".into()))?;
    let ps = owner_key::open_rooted_store(dir)?
        .ok_or_else(|| CoreError::Refused("this phone is not one of your devices yet".into()))?;
    let tz = offset_minutes(utc_offset_minutes);
    let now = now_utc_secs();
    if req.kind == OwnerActionKind::Revoke {
        let rows = filament_peerloop::access_store::grant_rows(ps.store(), Some(&me), ps.local_state(), now);
        let row = find_grant(&rows, req.grant.as_deref().unwrap_or_default()).map_err(CoreError::Usage)?;
        if let Some(why) = revoke_refusal(row) {
            return Err(CoreError::Refused(why));
        }
        let object = Object::Revoke { grant: row.name };
        let grant_object = Object::Grant(row.grant.clone());
        let names = Names::for_objects([&grant_object], |dk| owner_key::record_name(dir, dk));
        let text = sentence(&grant_object, &names, now, &tz);
        let screen = OwnerActionScreen {
            title: format!("Revoke grant {}", &hash_id(&row.name)[..12]),
            lines: vec![text],
            items: Vec::new(),
            question: "Revoke it?".into(),
            default_yes: false,
        };
        return Ok(Plan {
            me,
            objects_for: Box::new(move |_| vec![object.clone()]),
            items: Vec::new(),
            screen,
            done: Box::new(|_| "the grant is revoked".into()),
        });
    }
    let device = parse_key(&req.device_key)?;
    if device == me && req.kind != OwnerActionKind::Grant {
        return Err(CoreError::Usage("this phone cannot do that to itself".into()));
    }
    let name = owner_key::record_name(dir, &device).unwrap_or_else(|| "a device".into());
    let shown = format!("{name} ({})", &device_id(&device)[..8]);
    if let Some(why) = verb_of(req.kind).and_then(|v| filament_peerloop::owner_actions::refusal_in(&ps, &me, &device, v, &shown, now)) {
        return Err(CoreError::Usage(why));
    }
    match req.kind {
        OwnerActionKind::Revoke => unreachable!("a revoke is planned above"),
        OwnerActionKind::Remove => {
            let items = removal_items(&ps, &me, &device, &[]);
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
            let ids: Vec<(String, bool)> = items.iter().map(|p| (hash_id(&p.item.name), p.keepable)).collect();
            Ok(Plan {
                me,
                objects_for: Box::new(move |keeps| removal_objects(device, &items, keeps)),
                items: ids,
                screen,
                done: Box::new(move |kept| {
                    format!("{name} is removed; {kept} item{} it added re-signed", if kept == 1 { "" } else { "s" })
                }),
            })
        }
        OwnerActionKind::Unfreeze => {
            let frozen: Vec<Object> = filament_peerloop::access_store::freezes_of(ps.store(), &device)
                .into_iter()
                .map(|(h, _)| Object::Unfreeze { freeze: h })
                .collect();
            debug_assert!(!frozen.is_empty(), "the shared rule offers an unfreeze only for a frozen device");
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
            Ok(Plan {
                me,
                objects_for: Box::new(move |_| frozen.clone()),
                items: Vec::new(),
                screen,
                done: Box::new(move |_| format!("{name} is no longer frozen")),
            })
        }
        OwnerActionKind::Rename => {
            let want = req.new_name.clone().unwrap_or_default();
            let taken: std::collections::BTreeMap<[u8; 32], String> =
                filament_peerloop::access_store::owner_taken_names(ps.store(), Some(&me), ps.local_state(), now)
                    .into_iter()
                    .collect();
            let object = filament_peerloop::owner_plan::rename_object(ps.store(), &taken, device, &want, now)
                .ok_or_else(|| CoreError::Usage(format!("'{want}' leaves no usable name (letters, digits and dashes)")))?;
            let Object::Rename { name: to, .. } = &object else { unreachable!("rename_object makes a Rename") };
            let screen = OwnerActionScreen {
                title: format!("Rename {shown} to {to}"),
                lines: Vec::new(),
                items: Vec::new(),
                question: "Rename it?".into(),
                default_yes: false,
            };
            Ok(Plan {
                me,
                objects_for: Box::new(move |_| vec![object.clone()]),
                items: Vec::new(),
                screen,
                done: Box::new(move |_| format!("{name} is renamed")),
            })
        }
        OwnerActionKind::Freeze => {
            let all = list_auth_keys(ps.store(), Some(&me), ps.local_state(), now);
            let keys: Vec<_> = keys_created_on(&all, &device).into_iter().cloned().collect();
            let items = if keys.is_empty() {
                Vec::new()
            } else {
                vec![OwnerActionItem {
                    id: "revoke-join-keys".into(),
                    text: format!(
                        "Revoke the {} join key{} it created: {}",
                        keys.len(),
                        if keys.len() == 1 { "" } else { "s" },
                        keys.iter().map(|k| k.key_id.chars().take(12).collect::<String>()).collect::<Vec<_>>().join(", ")
                    ),
                    keepable: true,
                    keep: true,
                    why_not: None,
                }]
            };
            let ids: Vec<(String, bool)> = items.iter().map(|i| (i.id.clone(), i.keepable)).collect();
            let screen = OwnerActionScreen {
                title: format!("Freeze {shown}"),
                lines: vec![
                    "Its sessions close everywhere now, and everything it added stops counting until you decide (keep or remove each one when you remove it).".into(),
                    "This is final: to use this device again later, you add it back as a new device.".into(),
                ],
                items,
                question: format!("Freeze {name} now?"),
                default_yes: false,
            };
            let for_keys = keys.clone();
            Ok(Plan {
                me,
                objects_for: Box::new(move |ticked| {
                    let refs: Vec<&_> = for_keys.iter().collect();
                    freeze_objects(device, &refs, ticked.first().copied().unwrap_or(true), now).0
                }),
                items: ids,
                screen,
                done: Box::new(move |revoked| {
                    if revoked == 0 {
                        format!("{name} is frozen")
                    } else {
                        format!("{name} is frozen; its join keys are revoked")
                    }
                }),
            })
        }
        OwnerActionKind::Grant => {
            let word = req.verb.clone().unwrap_or_default().trim().to_ascii_lowercase();
            let unknown = || CoreError::Usage(format!("unknown verb '{word}': expected files, folders, shell, connect or route:<network>"));
            let verb = match word.as_str() {
                "connect" => GrantVerb::Connect,
                w => match w.strip_prefix("route:") {
                    Some(cidr) => {
                        let (a, l) = cidr.split_once('/').ok_or_else(unknown)?;
                        let prefix = a.parse().ok().zip(l.parse().ok()).and_then(|(a, l)| tunlion_objects::Prefix::new(a, l));
                        GrantVerb::Route(prefix.ok_or_else(unknown)?)
                    }
                    None => GrantVerb::Use(use_verb(w).ok_or_else(unknown)?),
                },
            };
            let from = parse_key(req.grantee_key.as_deref().unwrap_or_default())?;
            if let Some(end) = req.until {
                if end <= now {
                    return Err(CoreError::Usage("that end has already passed".into()));
                }
            }
            let mut members: std::collections::BTreeSet<DeviceKey> =
                filament_peerloop::access_store::member_keys(ps.store(), Some(&me), ps.local_state(), now).into_iter().collect();
            members.insert(me);
            let grant = grant_object(Grantee::Device(from), verb, Target::Device(device), req.until, None, None);
            let dir_owned = dir.to_path_buf();
            let who = move |d: &DeviceKey| owner_key::device_label(&dir_owned, d);
            if let Some(why) = grant_refusal(&members, &grant.from, &grant.target, &who) {
                return Err(CoreError::Refused(why));
            }
            // A device has one exit node: an exit grant replaces the one it
            // holds, revoked in the same signature (as `tunlion grant`).
            let rows = filament_peerloop::access_store::grant_rows(ps.store(), Some(&me), ps.local_state(), now);
            let replaced: Vec<_> =
                filament_peerloop::owner_plan::exit_grants_replaced(&rows, &grant).into_iter().cloned().collect();
            let exit = matches!(&grant.verb, GrantVerb::Route(p) if p.len() == 0);
            let object = Object::Grant(grant);
            let old: Vec<Object> = replaced.iter().map(|r| Object::Grant(r.grant.clone())).collect();
            let name = crate::access_rules::namer(dir, &ps, &me, now);
            let names = Names::for_objects(std::iter::once(&object).chain(old.iter()), |dk| Some(name(dk)));
            let mut lines = vec![sentence(&object, &names, now, &tz)];
            if exit {
                lines.push(crate::phone_net::exit_line(&names.device(&from), &names.device(&device)));
            }
            lines.extend(old.iter().map(|o| {
                format!("This replaces its exit node now: {} (revoked with this grant).", sentence(o, &names, now, &tz))
            }));
            let screen = OwnerActionScreen {
                title: "Grant".into(),
                lines,
                items: Vec::new(),
                question: "Sign it?".into(),
                default_yes: false,
            };
            Ok(Plan {
                me,
                objects_for: Box::new(move |_| {
                    let mut objects = vec![object.clone()];
                    objects.extend(replaced.iter().map(|r| Object::Revoke { grant: r.name }));
                    objects
                }),
                items: Vec::new(),
                screen,
                done: Box::new(|_| "the grant is signed".into()),
            })
        }
        OwnerActionKind::Never => {
            let word = req.verb.clone().unwrap_or_default();
            let verb = use_verb(&word).ok_or_else(|| CoreError::Usage(format!("unknown verb '{word}': expected files, folders or shell")))?;
            let object = Object::Never { who: tunlion_objects::Grantee::All, verb, on: tunlion_objects::Target::Device(device) };
            let names = Names::for_objects([&object], |dk| owner_key::record_name(dir, dk));
            let screen = OwnerActionScreen {
                title: format!("Never {} on {shown}", word.trim().to_ascii_lowercase()),
                lines: vec![
                    sentence(&object, &names, now, &tz),
                    "It wins over every rule. Only that device can switch it off again.".into(),
                ],
                items: Vec::new(),
                question: "Switch it on?".into(),
                default_yes: false,
            };
            Ok(Plan {
                me,
                objects_for: Box::new(move |_| vec![object.clone()]),
                items: Vec::new(),
                screen,
                done: Box::new(move |_| format!("never {} on {name}", word.trim().to_ascii_lowercase())),
            })
        }
    }
}

/// The screen for `req`. Reads only; signs nothing.
pub(crate) fn begin(dir: &Path, utc_offset_minutes: i32, req: &OwnerActionRequest) -> Result<OwnerActionScreen, CoreError> {
    Ok(plan(dir, utc_offset_minutes, req)?.screen)
}

/// The person's answer: `keep` names the items ticked (by `OwnerActionItem::id`),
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
        match p.items.iter().find(|(id, _)| id == k) {
            Some((_, true)) => {}
            Some(_) => return Err(CoreError::Usage(format!("{k} cannot be kept: it goes with the device"))),
            None => return Err(CoreError::Refused("the screen is out of date: an item it named is gone".into())),
        }
    }
    let keeps: Vec<bool> = p.items.iter().map(|(id, _)| keep.contains(id)).collect();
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
    // The daemon running here decides on the store: tell it what changed.
    let _ = tunlion_client::tell_daemon_access_changed(dir, tunlion_client::Confirm::Wait);
    // A removal says how many items it re-signed: every object after the
    // removal itself. Other actions say whether their one item was ticked.
    let ticked = match req.kind {
        OwnerActionKind::Remove => objects.len() - 1,
        _ => keeps.iter().filter(|k| **k).count(),
    };
    Ok(OwnerActionDone { lines: vec![(p.done)(ticked)], object_hash: hash_id(&signed.hash()) })
}
