//! Your own devices, enrolled with owner proof (docs/design-access.md,
//! section 1: "Adding one of your own devices asks for that proof once").
//!
//! An invitation join (`add --for device`) writes a fleet certificate and an
//! introduction; neither enrols. The `Enrol` needs owner proof, which only a
//! person gives:
//!
//! - at the add, with a person at the prompt: one touch signs it
//!   ([`enrol_joined`]), through the one owner-proof chain;
//! - with no owner credential at hand, or nobody at the prompt: it waits in
//!   the pending queue for `tunlion pending confirm` ([`backfill`]);
//! - an own device without one, recorded as joined as yours: queued the
//!   same way, once. A device certified by you with no invited kind on record
//!   (it joined before the record existed) is offered only after you say, at
//!   the prompt, that it is yours. A person's is never offered.
//!
//! "Once" is a list of the devices already offered, beside the pending queue:
//! an item the owner removed from the queue is not put back.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::Result;
use filament_peerloop::access_store::{device_id, is_owner_enrolled, now_utc_secs, PersistentAccessStore};
use serde_json::Value;
use tunlion_objects::{AskPayload, DeviceKey, Object};
use tunlion_owner_proof::OwnerVerifier;

use crate::cli_def::OwnerAuthArgs;
use crate::freeze_cmd::enrol_screen;
use crate::owner_proof::{confirm_yes_no, offered_owner_device_key, offered_touchid_key, open_initialized_store};
use filament_peerloop::own_enrol::Inviter;
use crate::owner_sign;

const OFFERED_FILE: &str = "own-enrol-offered.json";

fn offered_path(config_dir: &Path) -> PathBuf {
    config_dir.join(OFFERED_FILE)
}

fn load_offered(config_dir: &Path) -> BTreeSet<String> {
    std::fs::read_to_string(offered_path(config_dir))
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .unwrap_or_default()
        .into_iter()
        .collect()
}

fn mark_offered(config_dir: &Path, devs: &[DeviceKey]) -> Result<()> {
    let mut all = load_offered(config_dir);
    all.extend(devs.iter().map(device_id));
    let list: Vec<&String> = all.iter().collect();
    let path = offered_path(config_dir);
    if let Some(dir) = path.parent() {
        secret_write::create_private_dir_all(dir)?;
    }
    std::fs::write(&path, serde_json::to_vec(&list)?)?;
    Ok(())
}

/// One device record as the offer reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub(crate) name: String,
    pub(crate) key: DeviceKey,
    /// Its certificate was issued by this owner's fleet key.
    pub(crate) own_cert: bool,
    /// Positively recorded as joined as the owner's own device (`invitedAs`
    /// is `device`). Nothing else is offered: a record without it (a person's,
    /// one whose write failed) fails closed.
    pub(crate) recorded_own: bool,
    /// No invited kind recorded at all (a device that joined before the
    /// record existed): offered only after the owner says it is his.
    pub(crate) unmarked: bool,
    /// An ephemeral device (a runner): it leaves, it is never enrolled.
    pub(crate) ephemeral: bool,
    /// Owner-enrolled in this store already.
    pub(crate) enrolled: bool,
    /// When its access ends (the record's `principalExpires`), if bounded:
    /// its Enrol ends then too, never later.
    pub(crate) access_end: Option<u64>,
    /// When it was last seen (unix seconds; 0 when never).
    pub(crate) last_seen: u64,
    /// Its certificate was revoked: it is never offered nor asked about.
    pub(crate) revoked: bool,
}

/// How long a device may have been away and still be asked "is this yours?"
/// at `pending confirm`. One away longer is asked when it is back.
pub(crate) const ASK_IF_SEEN_WITHIN: u64 = 7 * 86_400;

/// Whether `pending` offers the own-device Enrols in this run: only to a
/// person at the prompt, never under `--json` or `--yes`, where a script
/// signs only what it queued. Pure.
pub(crate) fn backfill_runs(json: bool, yes: bool, interactive: bool) -> bool {
    interactive && !json && !yes
}

/// The Enrol for `c`: until its access ends, or with no end. Pure.
pub(crate) fn enrol_for(c: &Candidate) -> Object {
    crate::device_names::enrol_named_among(&mut Default::default(), c.key, c.access_end, &c.name)
}

/// Whether `c` is the owner's own device, as far as the offer may trust:
/// certified by this owner's fleet key, recorded as joined as his own device,
/// not ephemeral, not this device. Pure.
pub(crate) fn is_own(c: &Candidate, me: &DeviceKey) -> bool {
    c.own_cert && c.recorded_own && !c.ephemeral && c.key != *me
}

/// The devices to ask "is this yours?" about: certified by this owner, with
/// no invited kind recorded, not ephemeral, not this device, not enrolled,
/// never offered, access not ended, not revoked, and seen within
/// [`ASK_IF_SEEN_WITHIN`]. Pure.
pub(crate) fn to_ask<'a>(cands: &'a [Candidate], me: &DeviceKey, offered: &BTreeSet<String>, now: u64) -> Vec<&'a Candidate> {
    cands
        .iter()
        .filter(|c| c.own_cert && c.unmarked && !c.ephemeral && c.key != *me && !c.enrolled && !c.revoked)
        .filter(|c| c.last_seen > 0 && now.saturating_sub(c.last_seen) <= ASK_IF_SEEN_WITHIN)
        .filter(|c| c.access_end.is_none_or(|end| end > now) && !offered.contains(&device_id(&c.key)))
        .collect()
}

/// The own devices to offer an `Enrol` for now: [`is_own`], not enrolled,
/// never offered. Pure.
pub(crate) fn to_offer<'a>(
    cands: &'a [Candidate],
    me: &DeviceKey,
    offered: &BTreeSet<String>,
    now: u64,
) -> Vec<&'a Candidate> {
    let mut seen = BTreeSet::new();
    cands
        .iter()
        .filter(|c| is_own(c, me) && !c.enrolled && !c.revoked && c.access_end.is_none_or(|end| end > now))
        .filter(|c| !offered.contains(&device_id(&c.key)))
        .filter(|c| seen.insert(c.key))
        .collect()
}

/// The device records here, read for the offer. Empty unless this device
/// holds the fleet owner key (only the owner offers).
fn candidates(ps: &PersistentAccessStore, me: &DeviceKey) -> Vec<Candidate> {
    let Some(owner) = filament_peerloop::owner_authority::owner_pub(&crate::settings::config_dir()) else {
        return Vec::new();
    };
    candidates_for(ps, me, owner)
}

/// The device records here, `own_cert` meaning certified by `owner`.
fn candidates_for(ps: &PersistentAccessStore, me: &DeviceKey, owner: [u8; 32]) -> Vec<Candidate> {
    let records = crate::devices_store::store().devices_records();
    let now = now_utc_secs();
    records
        .iter()
        .filter_map(|r| {
            let name = r["name"].as_str()?.to_string();
            let cert = crate::device_view::device_cert_for(&name)?;
            Some(Candidate {
                key: cert.device_pub,
                own_cert: cert.user_pub == owner,
                recorded_own: r["invitedAs"].as_str() == Some("device"),
                unmarked: r.get("invitedAs").is_none_or(Value::is_null),
                ephemeral: filament_peerloop::recv::store::record_is_ephemeral(r),
                enrolled: is_owner_enrolled(ps.store(), Some(me), ps.local_state(), &cert.device_pub, now),
                access_end: r["principalExpires"].as_u64().filter(|e| *e > 0),
                last_seen: r["lastSeen"].as_u64().unwrap_or(0),
                revoked: r["certRevoked"].as_bool().unwrap_or(false),
                name,
            })
        })
        .collect()
}

/// Queue, once, an `Enrol` for each own device that has none. Returns the
/// names queued. Nothing happens on a device without the owner's access store.
pub(crate) fn backfill(config_dir: &Path) -> Result<Vec<String>> {
    if !PersistentAccessStore::exists(config_dir) {
        return Ok(Vec::new());
    }
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let ps = open_initialized_store(config_dir, OwnerVerifier::tunlion())?;
    let mut cands = candidates(&ps, &me);
    let offered = load_offered(config_dir);
    let now = now_utc_secs();
    // A device with no invited kind on record is someone's only if the owner
    // says so, here, at the prompt; a no is remembered (offered once).
    let asked: Vec<(String, DeviceKey, u64)> =
        to_ask(&cands, &me, &offered, now).iter().map(|c| (c.name.clone(), c.key, c.last_seen)).collect();
    if !asked.is_empty() {
        crate::render::line(ASK_INTRO);
    }
    for (name, key, seen) in asked {
        if confirm_yes_no(&ask_question(&name, seen, now), false)? {
            crate::devices_store::store().devices_mark_invited_as(&name, "device")?;
            if let Some(c) = cands.iter_mut().find(|c| c.key == key) {
                c.recorded_own = true;
            }
        } else {
            mark_offered(config_dir, &[key])?;
        }
    }
    let offered = load_offered(config_dir);
    let offer = to_offer(&cands, &me, &offered, now);
    if offer.is_empty() {
        return Ok(Vec::new());
    }
    let objects: Vec<Object> = offer.iter().map(|c| enrol_for(c)).collect();
    crate::owner_ceremony::Ceremony::queue_only(&objects, me)?;
    let keys: Vec<DeviceKey> = offer.iter().map(|c| c.key).collect();
    mark_offered(config_dir, &keys)?;
    Ok(offer.iter().map(|c| c.name.clone()).collect())
}

/// The line above the "is this yours?" questions. Pure.
pub(crate) const ASK_INTRO: &str =
    "  These devices joined with your certificate before whose they are was recorded. Say yes for each one that is yours, and it is enrolled in your mesh after you confirm.";

/// The question for one such device, with when it was last seen. Pure.
pub(crate) fn ask_question(name: &str, last_seen: u64, now: u64) -> String {
    let name = crate::access_target::shown(name);
    let seen = if now.saturating_sub(last_seen) < 300 {
        "online now".to_string()
    } else {
        format!("last seen {}", crate::pending_view::ago_words(last_seen, now))
    };
    format!("  Is {name} ({seen}) one of your own devices? [y/N]: ")
}

/// This device just joined as one of `owner_name`'s devices: record `inviter`
/// as the one device that may hand it a mesh, and say whose devices it joined
/// (one line, with the owner key's start; not a question: the owner said yes,
/// and typing the code or claiming the invitation was this device's consent).
/// `say` is false under `--json`, where the line would not be a result.
pub(crate) fn joined_as_own_device(owner_name: &str, inviter: Inviter, say: bool) -> Result<()> {
    let line = filament_peerloop::own_enrol::joining_line(owner_name, &inviter.fleet_user);
    filament_peerloop::own_enrol::record_inviter(&crate::settings::config_dir(), inviter)?;
    if say {
        crate::render::own_device_joining(&line);
    }
    Ok(())
}

/// The owner's own device `name` (key `dev`) just joined with his invitation:
/// sign its `Enrol` with one touch. With no owner proof given (nothing at
/// hand, a cancel, a wrong phrase), the `Enrol` waits in the pending queue
/// instead, and the line says where. Called with a person at the prompt.
pub(crate) async fn enrol_joined(name: &str, dev: DeviceKey) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    if is_owner_enrolled(ps.store(), Some(&me), ps.local_state(), &dev, now_utc_secs()) {
        return Ok(());
    }
    // The device that joined is matched by its record, so check that record
    // again: certified by this owner, recorded as his own device, not
    // ephemeral. Anything else is not offered.
    let cands = candidates(&ps, &me);
    let Some(joined) = cands.iter().find(|c| c.name == name && c.key == dev && is_own(c, &me)) else {
        return Ok(());
    };
    let object = enrol_for(joined);
    // One touch: a key at hand here (Touch ID, this device's owner-device
    // key), or the owner's phone, asked with the number on this screen (the
    // person at this prompt reads it). The phrase is never at hand: it is
    // not asked for here.
    let touchid = offered_touchid_key(&config_dir, &ps, Some(&me), &OwnerVerifier::tunlion()).is_some();
    let owner_key = offered_owner_device_key(&config_dir, &ps, Some(&me)).is_some();
    let phone = crate::phone_ask::phone_can_receive(&config_dir)
        && crate::phone_ask::core(&config_dir).offered(&AskPayload::Object(Box::new(object.clone())));
    let signed = if proof_at_hand(touchid, owner_key, phone) {
        enrol_screen(name, &dev);
        let auth = OwnerAuthArgs::default();
        match crate::owner_ceremony::Ceremony::signer_is_the_consent()
            .finish(&mut ps, std::slice::from_ref(&object), me, &auth, false, true)
            .await
        {
            Ok(crate::owner_ceremony::Outcome::Signed(s)) => Ok(s),
            Ok(_) => Err(anyhow::anyhow!("no owner key is at hand on this device")),
            Err(e) => Err(e),
        }
    } else {
        Err(anyhow::anyhow!("no owner key is at hand on this device"))
    };
    mark_offered(&config_dir, &[dev])?;
    match signed {
        Ok(_) => crate::render::own_device_enrolled(name),
        Err(e) => match after_no_proof(&e) {
            // The ask's own last line ("Declined on ...", "Cancelled ...")
            // is already on screen.
            AfterNoProof::Declined(_) => crate::render::indented_line(&declined_line(name)),
            AfterNoProof::Queue => {
                crate::owner_ceremony::Ceremony::queue_only(std::slice::from_ref(&object), me)?;
                // Nothing here could sign it: say where the owner key is.
                match (proof_at_hand(touchid, owner_key, phone), filament_peerloop::owner_authority::owner_authority(&config_dir)) {
                    (false, filament_peerloop::owner_authority::OwnerAuthority::Elsewhere(hs)) => {
                        for line in joined_without_key_lines(name, &hs) {
                            crate::render::line(&line);
                        }
                    }
                    _ => crate::render::indented_line(&queued_line(name, &why_not_signed(&e))),
                }
            }
        },
    }
    Ok(())
}

/// The line `add --for device` prints before the invitation when this
/// device holds no owner key: the enrolment the join needs is signed on the
/// device that holds one. Pure.
pub(crate) fn needs_owner_device_line(holders: &[String]) -> String {
    match holders {
        [] => "  This device holds no owner key: once the new device joins, it still needs enrolling in your mesh from a device that holds one, and this screen names the command.".to_string(),
        hs => format!(
            "  Your owner key is on {}, not here. Once the new device joins, this screen names the command to run there to make it one of your devices.",
            crate::owner_proof::and_list(hs)
        ),
    }
}

/// The lines after an own device joined here with no owner key at hand:
/// where to enrol it without the phrase, and that it also waits here. Pure.
pub(crate) fn joined_without_key_lines(name: &str, holders: &[String]) -> Vec<String> {
    let name = crate::access_target::shown(name);
    match holders {
        [] => vec![format!("  {}", queued_line(&name, "no owner key is at hand on this device"))],
        hs => vec![
            format!(
                "  {name} joined. Making it one of your devices needs your owner key, which is on {}: run this there:  tunlion add --for device, then `tunlion join <code>` on {name}",
                crate::owner_proof::and_list(hs)
            ),
            "  It also waits here for  tunlion pending confirm, which on this device takes your recovery phrase.".to_string(),
        ],
    }
}

/// The owner's own devices this device knows that are not enrolled in its
/// view of the mesh: certified by the same owner, joined as an own device or
/// with no kind recorded (never a person's), not a runner, not revoked,
/// access not ended, not this device. By name. Pure.
pub(crate) fn unenrolled_own<'a>(cands: &'a [Candidate], me: &DeviceKey, now: u64) -> Vec<&'a Candidate> {
    let mut seen = BTreeSet::new();
    cands
        .iter()
        .filter(|c| c.own_cert && (c.recorded_own || c.unmarked) && !c.ephemeral && !c.revoked && c.key != *me)
        .filter(|c| !c.enrolled && c.access_end.is_none_or(|end| end > now))
        .filter(|c| seen.insert(c.key))
        .collect()
}

/// [`unenrolled_own`] on this device, by its records and store. Works on a
/// device that does not hold the fleet key: "same owner" is the owner this
/// device's own certificate names.
pub(crate) fn unenrolled_own_here(config_dir: &Path) -> Vec<String> {
    if !PersistentAccessStore::exists(config_dir) {
        return Vec::new();
    }
    let (Ok(me), Ok(ps)) =
        (crate::overlay::overlay_pubkey_bytes(), open_initialized_store(config_dir, OwnerVerifier::tunlion()))
    else {
        return Vec::new();
    };
    let Some(owner) = crate::device_view::same_owner_key() else { return Vec::new() };
    let cands = candidates_for(&ps, &me, owner);
    unenrolled_own(&cands, &me, now_utc_secs()).into_iter().map(|c| c.name.clone()).collect()
}

/// The lines `pending` prints when nothing is queued here but own devices
/// are not enrolled: their enrolments wait where they were added, and how to
/// enrol them with the owner key. Empty when there is nothing to say. Pure.
pub(crate) fn nothing_queued_lines(unenrolled: &[String], key: &filament_peerloop::owner_authority::OwnerAuthority) -> Vec<String> {
    if unenrolled.is_empty() {
        return Vec::new();
    }
    let names: Vec<String> = unenrolled.iter().map(|n| crate::access_target::shown(n)).collect();
    let (are, they, were, them) = if names.len() == 1 { ("is", "it", "was", "it") } else { ("are", "they", "were", "them") };
    let mut out = vec![format!(
        "Nothing is queued on this device. {} {are} your {} but not in your mesh yet; a change queued where {they} {were} added waits on that device.",
        crate::owner_proof::and_list(&names),
        if names.len() == 1 { "device" } else { "devices" },
    )];
    out.push(match key {
        filament_peerloop::owner_authority::OwnerAuthority::OwnerDevice | filament_peerloop::owner_authority::OwnerAuthority::PasskeyHere => {
            format!("  To enrol {them} here with your owner key:")
        }
        filament_peerloop::owner_authority::OwnerAuthority::Elsewhere(hs) if !hs.is_empty() => {
            format!("  Your owner key is on {}; to enrol {them}, run there:", crate::owner_proof::and_list(hs))
        }
        _ => format!("  To enrol {them}, run on a device that holds your owner key:"),
    });
    out.extend(names.iter().map(|n| format!("    tunlion add --for device, then `tunlion join <code>` on {n}")));
    out
}

/// Whether the add signs the `Enrol` at once: some owner proof is at hand
/// here, a key on this device or a phone that can be asked. Pure.
pub(crate) fn proof_at_hand(touchid: bool, owner_key: bool, phone: bool) -> bool {
    touchid || owner_key || phone
}

/// What follows an `Enrol` the add could not sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AfterNoProof {
    /// The phone declined (or the wrong number was picked): final for this
    /// action, so nothing is queued (no weaker way after a decline, C11).
    Declined(String),
    /// Cancelled, expired, interrupted, or no proof here: it waits in the
    /// pending queue.
    Queue,
}

/// Pure: sort the error the signing ended with.
pub(crate) fn after_no_proof(e: &anyhow::Error) -> AfterNoProof {
    match e.downcast_ref::<crate::exit_codes::Reported>() {
        Some(crate::exit_codes::Reported(crate::exit_codes::ExitKind::Denied, Some(line)))
            if line != crate::phone_ask::CANCELLED_LINE =>
        {
            AfterNoProof::Declined(line.clone())
        }
        _ => AfterNoProof::Queue,
    }
}

/// The reason a queued line gives: the error's own words, or for a reported
/// cancel, a plain one. Pure.
fn why_not_signed(e: &anyhow::Error) -> String {
    match e.downcast_ref::<crate::exit_codes::Reported>() {
        Some(crate::exit_codes::Reported(_, Some(_))) => "nothing was signed".to_string(),
        _ => format!("{e:#}"),
    }
}

/// The line after a phone declined an own device's enrolment. Pure.
pub(crate) fn declined_line(name: &str) -> String {
    format!("{name} joined, but it is not enrolled in your mesh, and nothing was queued. To bring it in later:  tunlion add --for device, then `tunlion join <code>` on {name}")
}

/// The line after an add whose `Enrol` waits in the pending queue. Pure.
pub(crate) fn queued_line(name: &str, why: &str) -> String {
    format!(
        "{name} joined, and {why}, so it is not enrolled in your mesh yet. Confirm it with a passkey or your phrase:  tunlion pending confirm"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(seed: u8) -> Candidate {
        Candidate {
            name: format!("d{seed}"),
            key: [seed; 32],
            own_cert: true,
            recorded_own: true,
            unmarked: false,
            ephemeral: false,
            enrolled: false,
            access_end: None,
            last_seen: 1_000,
            revoked: false,
        }
    }

    fn names(v: Vec<&Candidate>) -> Vec<String> {
        v.into_iter().map(|c| c.name.clone()).collect()
    }

    #[test]
    fn only_own_unenrolled_devices_are_offered() {
        let me = [9u8; 32];
        let cands = vec![
            cand(1),
            Candidate { recorded_own: false, ..cand(2) },
            Candidate { ephemeral: true, ..cand(3) },
            Candidate { enrolled: true, ..cand(4) },
            Candidate { own_cert: false, ..cand(5) },
            Candidate { key: me, ..cand(6) },
            cand(7),
        ];
        assert_eq!(names(to_offer(&cands, &me, &BTreeSet::new(), 100)), ["d1", "d7"]);
    }

    #[test]
    fn a_bounded_device_is_enrolled_until_its_access_ends_and_an_ended_one_not_at_all() {
        let me = [9u8; 32];
        let cands = vec![Candidate { access_end: Some(500), ..cand(1) }, Candidate { access_end: Some(50), ..cand(2) }, cand(3)];
        let got = to_offer(&cands, &me, &BTreeSet::new(), 100);
        assert_eq!(names(got.clone()), ["d1", "d3"], "the device whose access ended at 50 is not offered");
        assert_eq!(enrol_for(got[0]), Object::Enrol { device: [1; 32], until: Some(500), name: Some("d1".into()) });
        assert_eq!(enrol_for(got[1]), Object::Enrol { device: [3; 32], until: None, name: Some("d3".into()) });
    }

    #[test]
    fn only_a_person_at_the_prompt_is_offered_the_enrols() {
        assert!(backfill_runs(false, false, true));
        assert!(!backfill_runs(true, false, true), "--json");
        assert!(!backfill_runs(false, true, true), "--yes");
        assert!(!backfill_runs(false, false, false), "no terminal");
    }

    #[test]
    fn a_device_with_no_recorded_kind_is_only_asked_about() {
        let me = [9u8; 32];
        let cands = vec![
            Candidate { recorded_own: false, unmarked: true, ..cand(1) },
            Candidate { recorded_own: false, unmarked: false, ..cand(2) },
            Candidate { recorded_own: false, unmarked: true, enrolled: true, ..cand(3) },
        ];
        assert!(to_offer(&cands, &me, &BTreeSet::new(), 100).is_empty(), "nothing is offered without the owner's yes");
        assert_eq!(names(to_ask(&cands, &me, &BTreeSet::new(), 100)), ["d1"], "only the unmarked, unenrolled one is asked about");
        let said_no: BTreeSet<String> = [device_id(&[1u8; 32])].into_iter().collect();
        assert!(to_ask(&cands, &me, &said_no, 100).is_empty(), "a no is asked once");
    }

    #[test]
    fn a_revoked_or_long_offline_device_is_not_asked_about() {
        let me = [9u8; 32];
        let now = 1_000 + 30 * 86_400;
        let unmarked = |seed| Candidate { recorded_own: false, unmarked: true, last_seen: now - 3600, ..cand(seed) };
        let cands = vec![
            unmarked(1),
            Candidate { revoked: true, ..unmarked(2) },
            Candidate { last_seen: now - 8 * 86_400, ..unmarked(3) },
            Candidate { last_seen: 0, ..unmarked(4) },
            Candidate { last_seen: now - 6 * 86_400, ..unmarked(5) },
        ];
        assert_eq!(names(to_ask(&cands, &me, &BTreeSet::new(), now)), ["d1", "d5"]);
        assert!(to_offer(&[Candidate { revoked: true, ..cand(6) }], &me, &BTreeSet::new(), now).is_empty());
    }

    #[test]
    fn golden_the_question_says_when_the_device_was_seen() {
        let now = 1_000_000;
        assert_eq!(ask_question("build-1", now - 10, now), "  Is build-1 (online now) one of your own devices? [y/N]: ");
        assert_eq!(
            ask_question("colab-a100", now - 2 * 86_400 - 60, now),
            "  Is colab-a100 (last seen 2 days ago) one of your own devices? [y/N]: "
        );
        assert_eq!(ask_question("pop-os", now - 3 * 3600, now), "  Is pop-os (last seen 3 hours ago) one of your own devices? [y/N]: ");
    }

    #[test]
    fn golden_add_says_the_enrolment_needs_the_owner_device() {
        assert_eq!(
            needs_owner_device_line(&["macs-macbook-pro".into()]),
            "  Your owner key is on macs-macbook-pro, not here. Once the new device joins, this screen names the command to run there to make it one of your devices."
        );
        assert_eq!(
            joined_without_key_lines("pixel", &["macs-macbook-pro".into()]),
            [
                "  pixel joined. Making it one of your devices needs your owner key, which is on macs-macbook-pro: run this there:  tunlion add --for device, then `tunlion join <code>` on pixel",
                "  It also waits here for  tunlion pending confirm, which on this device takes your recovery phrase.",
            ]
        );
        assert!(needs_owner_device_line(&[]).starts_with("  This device holds no owner key"));
    }

    #[test]
    fn golden_nothing_queued_here_says_where_and_how() {
        let names = vec!["pixel".to_string(), "build-1".to_string()];
        assert_eq!(
            nothing_queued_lines(&names, &filament_peerloop::owner_authority::OwnerAuthority::OwnerDevice),
            [
                "Nothing is queued on this device. pixel and build-1 are your devices but not in your mesh yet; a change queued where they were added waits on that device.",
                "  To enrol them here with your owner key:",
                "    tunlion add --for device, then `tunlion join <code>` on pixel",
                "    tunlion add --for device, then `tunlion join <code>` on build-1",
            ]
        );
        assert_eq!(
            nothing_queued_lines(&names[..1], &filament_peerloop::owner_authority::OwnerAuthority::Elsewhere(vec!["macs-macbook-pro".into()])),
            [
                "Nothing is queued on this device. pixel is your device but not in your mesh yet; a change queued where it was added waits on that device.",
                "  Your owner key is on macs-macbook-pro; to enrol it, run there:",
                "    tunlion add --for device, then `tunlion join <code>` on pixel",
            ]
        );
        assert!(nothing_queued_lines(&[], &filament_peerloop::owner_authority::OwnerAuthority::OwnerDevice).is_empty());
    }

    #[test]
    fn unenrolled_own_devices_leave_out_people_runners_and_the_revoked() {
        let me = [9u8; 32];
        let cands = vec![
            cand(1),
            Candidate { recorded_own: false, unmarked: true, ..cand(2) },
            Candidate { recorded_own: false, unmarked: false, ..cand(3) },
            Candidate { ephemeral: true, ..cand(4) },
            Candidate { revoked: true, ..cand(5) },
            Candidate { enrolled: true, ..cand(6) },
            Candidate { own_cert: false, ..cand(7) },
            Candidate { access_end: Some(50), ..cand(8) },
            Candidate { key: me, ..cand(10) },
        ];
        assert_eq!(names(unenrolled_own(&cands, &me, 100)), ["d1", "d2"]);
    }

    #[test]
    fn a_device_is_offered_once() {
        let me = [9u8; 32];
        let cands = vec![cand(1), cand(2)];
        let offered: BTreeSet<String> = [device_id(&[1u8; 32])].into_iter().collect();
        assert_eq!(names(to_offer(&cands, &me, &offered, 100)), ["d2"]);
        let all: BTreeSet<String> = [device_id(&[1u8; 32]), device_id(&[2u8; 32])].into_iter().collect();
        assert!(to_offer(&cands, &me, &all, 100).is_empty());
    }

    #[test]
    fn two_records_of_one_key_offer_it_once() {
        let me = [9u8; 32];
        let cands = vec![cand(1), Candidate { name: "again".into(), ..cand(1) }];
        assert_eq!(names(to_offer(&cands, &me, &BTreeSet::new(), 100)), ["d1"]);
    }

    #[test]
    fn the_phone_counts_as_proof_at_hand() {
        assert!(proof_at_hand(false, false, true), "a phone that can be asked signs at the add");
        assert!(proof_at_hand(true, false, false));
        assert!(proof_at_hand(false, true, false));
        assert!(!proof_at_hand(false, false, false), "nothing here: it queues");
    }

    #[test]
    fn a_phone_decline_is_final_and_a_cancel_queues() {
        use crate::exit_codes::{ExitKind, Reported};
        let declined = anyhow::Error::new(Reported(ExitKind::Denied, Some("Declined on Pixel. Nothing was signed.".into())));
        assert_eq!(after_no_proof(&declined), AfterNoProof::Declined("Declined on Pixel. Nothing was signed.".into()));
        // #1127's rule: a withdraw from outside ends the run, nothing signed.
        // It is final here too: nothing is queued behind it.
        let withdrawn = anyhow::Error::new(Reported(ExitKind::Denied, Some("Withdrawn. Nothing was signed.".into())));
        assert_eq!(after_no_proof(&withdrawn), AfterNoProof::Declined("Withdrawn. Nothing was signed.".into()));
        let cancelled = anyhow::Error::new(Reported(ExitKind::Denied, Some(crate::phone_ask::CANCELLED_LINE.into())));
        assert_eq!(after_no_proof(&cancelled), AfterNoProof::Queue);
        assert_eq!(after_no_proof(&anyhow::anyhow!("no owner key is at hand on this device")), AfterNoProof::Queue);
        assert_eq!(
            declined_line("pixel"),
            "pixel joined, but it is not enrolled in your mesh, and nothing was queued. To bring it in later:  tunlion add --for device, then `tunlion join <code>` on pixel"
        );
    }

    #[test]
    fn the_queued_line_names_the_device_and_a_command_that_exists() {
        let line = queued_line("ovl-b", "no owner key is at hand on this device");
        assert!(line.starts_with("ovl-b joined, and no owner key is at hand"), "{line}");
        assert!(line.ends_with("tunlion pending confirm"), "{line}");
    }

    #[test]
    fn the_offered_list_round_trips() {
        let dir = std::env::temp_dir().join(format!("tunlion-own-offered-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(load_offered(&dir).is_empty());
        mark_offered(&dir, &[[1u8; 32]]).unwrap();
        mark_offered(&dir, &[[2u8; 32], [1u8; 32]]).unwrap();
        let got = load_offered(&dir);
        assert_eq!(got.len(), 2);
        assert!(got.contains(&device_id(&[2u8; 32])));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One mechanism for "the certificate was stored": a joiner opens the
    /// grant with `own_enrol::open_enrol_grant` and answers `enrol-ack` or
    /// `enrol-nack` with the reason. A joiner that opens the sealed grant
    /// itself drops what it cannot read without a word, and the owner then
    /// says "did not confirm it stored the certificate" for a certificate the
    /// device never could use. Pure scan, cut before each file's tests.
    #[test]
    fn a_joiner_that_cannot_use_the_certificate_says_why() {
        fn opens_grant_itself(src: &str) -> bool {
            src.contains("open_sealed(&sk, &na, &sb)")
        }
        assert!(
            opens_grant_itself("if let Ok(pt) = identity::open_sealed(&sk, &na, &sb) { if let Ok(grant) = serde_json::from_slice(&pt) {"),
            "the detector must see the old shape"
        );
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for f in ["cli/src/pair_cmd.rs", "crates/tunlion-core/src/join_codes.rs"] {
            let full = std::fs::read_to_string(root.join(f)).unwrap_or_else(|e| panic!("{f}: {e}"));
            // pair_cmd.rs has an early test module, so both are read whole.
            let src = &full;
            assert!(!opens_grant_itself(src), "{f}: opens the sealed grant itself (use open_enrol_grant)");
            assert!(src.contains("own_enrol::open_enrol_grant("), "{f}: does not use open_enrol_grant");
            assert!(src.contains("own_enrol::enrol_nack("), "{f}: never says why it refused a certificate");
        }
    }

    /// One consent per ceremony: the owner's "Add it?" is the only yes. Typing
    /// the code (or claiming the invitation) is the joiner's consent, so no
    /// joining side asks a second question, holds one for the app, or carries
    /// one in a join result. Source guard over every file that could ask it;
    /// each file is read up to its test module so this list cannot match
    /// itself.
    #[test]
    fn the_joiner_is_asked_nothing_the_owner_already_asked() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let files = [
            "cli/src/own_device.rs",
            "cli/src/enrollment.rs",
            "cli/src/pair_cmd.rs",
            "cli/src/render.rs",
            "crates/tunlion-core/src/enrollment.rs",
            "crates/tunlion-core/src/ffi.rs",
            "crates/tunlion-core/src/lib.rs",
            "crates/tunlion-core/src/join_codes.rs",
            "crates/tunlion-core/src/bin/join-key.rs",
            "crates/tunlion-core/src/bin/join-invitation.rs",
            "crates/filament-peerloop/src/own_enrol.rs",
        ];
        let second_questions = [
            "consent_question",
            "consent_and_record",
            "hold_pending_inviter",
            "accept_pending_inviter",
            "held_question",
            "owner_consent",
            "answer_owner(",
            "pending_owner_consent",
            "gives that owner full control",
        ];
        let mut found = Vec::new();
        for f in files {
            let text = std::fs::read_to_string(root.join(f)).unwrap_or_else(|e| panic!("{f}: {e}"));
            // A Windows checkout has CRLF line ends: split on one form of them.
            let text = text.replace("\r\n", "\n");
            let code = text.split("#[cfg(test)]\nmod ").next().unwrap();
            for q in second_questions {
                if code.contains(q) {
                    found.push(format!("{f}: {q}"));
                }
            }
        }
        assert!(found.is_empty(), "a joiner's second question is back: {found:#?}");
    }

    /// The owner is never silent while it waits: after its yes it says it is
    /// waiting for the device to accept, and when the device stored the
    /// certificate it says the device is one of its own. Source guard over the
    /// ceremony (read whole), plus the wording.
    #[test]
    fn the_owner_says_it_is_waiting_and_says_when_it_is_done() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(root.join("src/pair_cmd.rs")).unwrap();
        // The whole file: its test modules sit among the code, and they never
        // call these.
        for call in ["render::own_device_waiting(", "render::own_device_done("] {
            assert!(text.contains(call), "the ceremony never calls {call}");
        }
        assert_eq!(crate::render::wording_own_device_waiting("pop"), "  waiting for pop to accept...");
        assert_eq!(crate::render::wording_own_device_done("pop"), "  done: pop is one of your devices");
    }
}
