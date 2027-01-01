//! How the access commands sign (docs/design-access.md sections 1, 4 and 5).
//!
//! - **Device layer:** a change to this device's own access (a grant on it, a
//!   revoke of one, its own never switch) is signed with this device's key.
//! - **Fleet layer:** anything else needs owner proof, through the one
//!   owner-proof path ([`crate::owner_proof::sign_with_owner_auth`]). A run with
//!   a person at the prompt signs after they confirm the screen. A run without
//!   one (no terminal, `--json` or `--yes`) signs nothing: it queues the change
//!   for `tunlion pending confirm`, where a person confirms it.

use anyhow::Result;
use filament_peerloop::access_store::{PersistentAccessStore, hash_id};
use tunlion_objects::{BatchItem, DeviceKey, Hash, Object, PublicKey, Signed};
use tunlion_owner_proof::batch;

use crate::cli_def::OwnerAuthArgs;
use crate::exit_codes::{ExitKind, err};
use crate::owner_proof::{
    build_batch_plan, build_pending_entry, load_pending_entries, objects_allow_touchid,
    persist_counter_update, save_pending_entries, sign_with_owner_auth, sign_with_owner_auth_confirmed, verifier_from_args,
};
use crate::policy::interactive_allowed;

/// How a fleet-layer change goes ahead in this run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// A person is at the prompt: show the screen, confirm, sign.
    Sign,
    /// Print the passkey challenge for the change; sign nothing.
    Challenge,
    /// Nobody is at the prompt: queue for `tunlion pending confirm`.
    Queue,
    /// No terminal, no `--yes`, no named proof: the desktop app's owner
    /// unlock (the owner's phone, then this device's owner key), never the
    /// phrase and never the key held in a file.
    Unlock,
}

/// The mode for a fleet-layer change. Pure: `can_prompt` is a terminal and
/// no `--json`. `--yes` skips the prompt, so it queues too: no flag lets an
/// unattended run sign.
pub(crate) fn mode(can_prompt: bool, yes: bool, auth: &OwnerAuthArgs) -> Result<Mode> {
    if auth.challenge {
        return Ok(Mode::Challenge);
    }
    if can_prompt && !yes {
        return Ok(Mode::Sign);
    }
    if auth.owner_device || auth.phrase_file.is_some() || auth.assertion_file.is_some() {
        return Err(err(
            ExitKind::Usage,
            "without its confirmation prompt (no terminal, --json or --yes) this signs nothing: it queues the change for `tunlion pending confirm`; drop --primary-device, --phrase-file and --assertion-file",
        ));
    }
    Ok(Mode::Queue)
}

/// The mode for this process.
pub(crate) fn mode_here(json: bool, yes: bool, auth: &OwnerAuthArgs) -> Result<Mode> {
    mode(!json && interactive_allowed(), yes, auth)
}

/// The mode for the lost-device actions (`freeze`, `remove`): an unattended
/// `--json` run with no `--yes` and no proof named is the desktop app asking
/// the owner to unlock this device's owner key, so it signs there or refuses
/// at the signer; it never queues. `--yes` and every other combination keep
/// [`mode`]'s rule. Pure.
pub(crate) fn mode_unlock(can_prompt: bool, yes: bool, auth: &OwnerAuthArgs) -> Result<Mode> {
    if auth.challenge {
        return Ok(Mode::Challenge);
    }
    if !can_prompt && !yes && crate::auth_keys::touch_id_only(auth) {
        return Ok(Mode::Unlock);
    }
    mode(can_prompt, yes, auth)
}

/// The mode for a rename ([`mode_unlock`]'s), except that an unattended run
/// with no unlock reachable here (no phone to ask, no Touch ID key) queues
/// for `tunlion pending confirm` instead of refusing. A rename is not a
/// lost-device action that must land now, and queueing signs nothing: an
/// owner device whose only owner key is a file still never signs
/// unattended, it confirms at its terminal. Pure.
pub(crate) fn unlock_or_queue(mode: Mode, unlock_reachable: bool) -> Mode {
    match mode {
        Mode::Unlock if !unlock_reachable => Mode::Queue,
        m => m,
    }
}

/// [`mode_unlock`] for this process.
pub(crate) fn mode_here_unlock(json: bool, yes: bool, auth: &OwnerAuthArgs) -> Result<Mode> {
    mode_unlock(!json && interactive_allowed(), yes, auth)
}

/// The one object a confirmation signs: the change itself, or a batch of the
/// changes, each queued by this device. Pure.
pub(crate) fn one_object(objects: &[Object], self_dev: DeviceKey) -> Result<Object> {
    match objects {
        [] => Err(err(ExitKind::Usage, "nothing to sign")),
        [one] => Ok(one.clone()),
        many => {
            let items: Vec<BatchItem> =
                many.iter().map(|o| BatchItem { queued_by: self_dev, object: o.clone() }).collect();
            batch::batch(&items).map_err(|e| err(ExitKind::Usage, e.to_string()))
        }
    }
}

/// The name each change will have once signed by `signer` inside `object`.
pub(crate) fn names(object: &Object, signer: &PublicKey, hash: Hash) -> Vec<Hash> {
    match object {
        Object::Batch { items } => items.iter().map(|i| Signed::item_name(&i.object, signer)).collect(),
        _ => vec![hash],
    }
}

/// Sign `objects` with owner proof (one confirmation) and record them.
/// `allow_rank1` false refuses the owner-device key. Returns the signed object.
pub(crate) async fn sign_now(
    ps: &mut PersistentAccessStore,
    objects: &[Object],
    self_dev: DeviceKey,
    auth: &OwnerAuthArgs,
    allow_rank1: bool,
    confirmed: bool,
) -> Result<Signed> {
    sign_now_checked(ps, objects, self_dev, auth, allow_rank1, confirmed, |_| Ok(())).await
}

/// [`sign_now`], with `still_valid` run on the store read again after the
/// owner proof returned and before the signed object is recorded: a prompt
/// (Touch ID, the phrase, the phone) can sit open while the world changes.
/// An error from it records nothing.
pub(crate) async fn sign_now_checked(
    ps: &mut PersistentAccessStore,
    objects: &[Object],
    self_dev: DeviceKey,
    auth: &OwnerAuthArgs,
    allow_rank1: bool,
    confirmed: bool,
    still_valid: impl Fn(&PersistentAccessStore) -> Result<()>,
) -> Result<Signed> {
    let config_dir = crate::settings::config_dir();
    let verifier = verifier_from_args(auth)?;
    let object = one_object(objects, self_dev)?;
    let (signed, counter) = if confirmed {
        sign_with_owner_auth_confirmed(
            &config_dir,
            &*ps,
            object,
            auth,
            allow_rank1,
            objects_allow_touchid(objects),
            &verifier,
        )?
    } else {
        sign_with_owner_auth(
            &config_dir,
            &*ps,
            object,
            auth,
            allow_rank1,
            objects_allow_touchid(objects),
            &verifier,
        )?
    };
    record_signed(&config_dir, ps, signed, counter, still_valid).await
}

/// Sign `objects` with the no-terminal owner unlock (phone, then this
/// device's owner key) through the same door and record them. Refuses when
/// neither can sign; never the phrase and never the key held in a file.
pub(crate) async fn sign_now_unattended(
    ps: &mut PersistentAccessStore,
    objects: &[Object],
    self_dev: DeviceKey,
    auth: &OwnerAuthArgs,
    allow_touchid: bool,
) -> Result<Signed> {
    let config_dir = crate::settings::config_dir();
    let verifier = verifier_from_args(auth)?;
    let object = one_object(objects, self_dev)?;
    let self_key = crate::overlay::overlay_pubkey_bytes().ok();
    let (signed, counter) = crate::owner_proof::sign_with_owner_auth_unattended(
        &config_dir,
        &*ps,
        self_key.as_ref(),
        object,
        allow_touchid,
        &verifier,
    )?;
    record_signed(&config_dir, ps, signed, counter, |_| Ok(())).await
}

async fn record_signed(
    config_dir: &std::path::Path,
    ps: &mut PersistentAccessStore,
    signed: Signed,
    counter: Option<(String, u32)>,
    still_valid: impl Fn(&PersistentAccessStore) -> Result<()>,
) -> Result<Signed> {
    ps.reload_incremental().map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    still_valid(&*ps)?;
    ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    persist_counter_update(config_dir, counter)?;
    crate::membership_confirm::after_change().await;
    Ok(signed)
}

/// Print the passkey challenge for `objects` as one confirmation would sign
/// them. Signs nothing.
pub(crate) fn challenge(
    ps: &PersistentAccessStore,
    objects: &[Object],
    self_dev: DeviceKey,
    auth: &OwnerAuthArgs,
    json: bool,
) -> Result<()> {
    let verifier = verifier_from_args(auth)?;
    let object = one_object(objects, self_dev)?;
    crate::owner_proof::print_or_json_challenge(&object, Some(ps), auth, &verifier, json, None, None)
}

/// Queue `objects` for `tunlion pending confirm`, skipping any already
/// queued. Returns (newly queued, pending count, whether the confirming
/// screen defaults to Review).
pub(crate) fn queue(objects: &[Object], self_dev: DeviceKey) -> Result<(usize, usize, bool)> {
    let config_dir = crate::settings::config_dir();
    let mut entries = load_pending_entries(&config_dir)?;
    let mut added: usize = 0;
    for o in objects {
        let e = build_pending_entry(o, self_dev, Some(crate::display_name()))?;
        if entries.iter().any(|x| x.kind == e.kind && x.body_cbor_hex == e.body_cbor_hex) {
            continue;
        }
        entries.push(e);
        added += 1;
    }
    // One enrolment per device: a second one for a device already queued is
    // merged here (the shorter limit is kept), not queued beside it.
    let before = entries.len();
    let (entries, _) = crate::pending_view::coalesce(entries);
    added = added.saturating_sub(before - entries.len());
    let plan = build_batch_plan(&entries, &self_dev)?;
    save_pending_entries(&config_dir, &entries)?;
    Ok((added, entries.len(), plan.needs_review))
}

/// Sign a device-layer change with this device's own key and record it.
pub(crate) async fn sign_as_device(ps: &mut PersistentAccessStore, object: Object) -> Result<Signed> {
    let id = crate::overlay::load_identity()?;
    let signed = Signed::sign(object, PublicKey::ed25519(id.public_key_bytes()), |m| id.sign(m).to_vec());
    ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    crate::membership_confirm::after_change().await;
    Ok(signed)
}

/// Sign `objects` as this device and insert them as one change: all of them,
/// or none ([`PersistentAccessStore::insert_all_or_none`]).
pub(crate) async fn sign_all_as_device(ps: &mut PersistentAccessStore, objects: Vec<Object>) -> Result<Vec<Signed>> {
    let id = crate::overlay::load_identity()?;
    let signed: Vec<Signed> = objects.into_iter().map(|o| Signed::sign(o, PublicKey::ed25519(id.public_key_bytes()), |m| id.sign(m).to_vec())).collect();
    ps.insert_all_or_none(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    crate::membership_confirm::after_change().await;
    Ok(signed)
}

/// What a queued run returns after printing its result: exit 17, nothing
/// more printed. Not signed is not done.
pub(crate) fn queued_exit() -> anyhow::Error {
    crate::exit_codes::reported_because(ExitKind::Queued, "queued for owner confirmation")
}

/// The `error` object of a queued result: not done yet, so `ok` is false and
/// the exit is 17, as for any result that is not a success (SKILL rule 2).
pub(crate) fn queued_error() -> serde_json::Value {
    serde_json::json!({
        "code": "queued",
        "exit": ExitKind::Queued.code(),
        "message": "queued for owner confirmation: a person confirms with `tunlion pending confirm`",
    })
}

/// The one-line note a queued change prints.
pub(crate) fn queued_text(added: usize, count: usize) -> String {
    format!("queued for owner confirmation ({added} new, {count} pending): a person confirms with `tunlion pending confirm`")
}

pub(crate) fn short(h: &Hash) -> String {
    hash_id(h)[..12].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> OwnerAuthArgs {
        OwnerAuthArgs {
            phrase_file: None,
            owner_device: false,
            assertion_file: None,
            rp_id: None,
            origin: None,
            challenge: false,
            signing_passkey: None,
        }
    }

    #[test]
    fn only_a_prompted_run_signs() {
        assert_eq!(mode(true, false, &auth()).unwrap(), Mode::Sign);
        assert_eq!(mode(false, false, &auth()).unwrap(), Mode::Queue);
        assert_eq!(mode(true, true, &auth()).unwrap(), Mode::Queue, "--yes skips the prompt, so it queues");
        let mut a = auth();
        a.challenge = true;
        assert_eq!(mode(false, true, &a).unwrap(), Mode::Challenge);
    }

    #[test]
    fn an_unattended_run_refuses_every_signing_credential() {
        let mut a = auth();
        a.owner_device = true;
        assert!(mode(false, false, &a).is_err());
        assert!(mode(true, true, &a).is_err());
        assert_eq!(mode(true, false, &a).unwrap(), Mode::Sign);
        let mut a = auth();
        a.phrase_file = Some("-".into());
        assert!(mode(false, false, &a).is_err());
        let mut a = auth();
        a.assertion_file = Some("x.json".into());
        assert!(mode(true, true, &a).is_err());
    }

    #[test]
    fn only_the_lost_device_actions_unlock_without_a_terminal() {
        let mut a = auth();
        assert_eq!(mode_unlock(false, false, &a).unwrap(), Mode::Unlock);
        assert_eq!(mode_unlock(false, true, &a).unwrap(), Mode::Queue, "--yes still queues");
        assert_eq!(mode_unlock(true, false, &a).unwrap(), Mode::Sign);
        a.phrase_file = Some("-".into());
        assert!(mode_unlock(false, false, &a).is_err(), "a named proof keeps the old no-terminal refusal");
    }

    #[test]
    fn several_changes_are_one_batch_queued_by_this_device() {
        let me = [9; 32];
        let f = Object::Freeze { device: [1; 32] };
        let k = Object::KeyRevoke { key_id: [2; 8], at: 5 };
        assert_eq!(one_object(std::slice::from_ref(&f), me).unwrap(), f);
        let Object::Batch { items } = one_object(&[f.clone(), k.clone()], me).unwrap() else { panic!() };
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(|i| i.queued_by == me));
        assert!(one_object(&[], me).is_err());
        assert!(one_object(&[f.clone(), f], me).is_err(), "the same change twice is refused");
    }
}
