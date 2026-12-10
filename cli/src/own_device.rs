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
use tunlion_objects::{DeviceKey, Object};
use tunlion_owner_proof::OwnerVerifier;

use crate::cli_def::OwnerAuthArgs;
use crate::freeze_cmd::{enrol_screen, EnrolFrom};
use crate::owner_proof::{confirm_yes_no, offered_owner_device_key, offered_touchid_key, open_initialized_store};
use filament_peerloop::own_enrol::Inviter;
use crate::owner_sign;
use crate::ui;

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
        std::fs::create_dir_all(dir)?;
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
    Object::Enrol { device: c.key, until: c.access_end }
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
    let Some(owner) = crate::load_owner_key().map(|k| k.public_key_bytes()) else {
        return Vec::new();
    };
    let records: Vec<Value> = std::fs::read_to_string(crate::devices_store::devices_path())
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<Value>>(&raw).ok())
        .unwrap_or_default();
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
        ui::say(ASK_INTRO);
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
    owner_sign::queue(&objects, me)?;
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

/// Ask this device's person whether it joins as one of `owner_name`'s
/// devices, which gives that owner full control of it, and only on a yes
/// record `inviter` as the one device that may hand it a mesh. Default no.
/// Called only with a person at the prompt.
pub(crate) fn consent_and_record(
    owner_name: &str,
    inviter: Inviter,
    by: filament_peerloop::own_enrol::ClaimedBy,
) -> Result<bool> {
    let question = filament_peerloop::own_enrol::consent_question(owner_name, &inviter.fleet_user, by);
    let name = filament_peerloop::own_enrol::claimed_name(owner_name);
    if !confirm_yes_no(&format!("  {question} [y/N]: "), false)? {
        ui::say(&format!(
            "  This device stays outside \"{name}\"'s mesh: that owner can still grant it access, but never controls it."
        ));
        return Ok(false);
    }
    filament_peerloop::own_enrol::record_inviter(&crate::settings::config_dir(), inviter)?;
    ui::say(&format!(
        "{} this device takes \"{name}\"'s mesh once that owner enrols it with owner proof",
        ui::paint(ui::Tone::Ok, "ok")
    ));
    Ok(true)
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
    // key). The phrase is never at hand: it is not asked for here.
    let at_hand = offered_touchid_key(&config_dir, &ps, Some(&me), &OwnerVerifier::tunlion()).is_some()
        || offered_owner_device_key(&config_dir, &ps, Some(&me)).is_some();
    let signed = if at_hand {
        enrol_screen(name, &dev, EnrolFrom::Invited);
        let auth = OwnerAuthArgs::default();
        owner_sign::sign_now(&mut ps, std::slice::from_ref(&object), me, &auth, true).await
    } else {
        Err(anyhow::anyhow!("no owner key is at hand on this device"))
    };
    mark_offered(&config_dir, &[dev])?;
    match signed {
        Ok(_) => ui::say(&format!("{} {name} is enrolled", ui::paint(ui::Tone::Ok, "ok"))),
        Err(e) => {
            owner_sign::queue(std::slice::from_ref(&object), me)?;
            ui::say(&format!("  {}", queued_line(name, &format!("{e:#}"))));
        }
    }
    Ok(())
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
        assert_eq!(enrol_for(got[0]), Object::Enrol { device: [1; 32], until: Some(500) });
        assert_eq!(enrol_for(got[1]), Object::Enrol { device: [3; 32], until: None });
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
}
