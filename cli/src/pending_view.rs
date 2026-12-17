//! What a person reads about a pending owner change: a sentence with the
//! device's name and the time limit in words, never a raw 64-hex key or a
//! Unix timestamp. `--json` keeps the exact forms (`describe_object`).
//!
//! - A device is named by the name this device gave it. When two devices on
//!   one screen share a name, or a device has no name here, a short labelled
//!   fingerprint tells them apart: `key 81eb 37bf`.
//! - A time limit reads `for 7 days, until Thu 17 Dec 18:00`, or `until you
//!   remove it` when there is none.
//! - The same device queued twice for enrolment is kept once (see
//!   [`coalesce`]): the shorter time limit wins, because it is the narrower
//!   grant and a wider one can be queued again; with equal limits the later
//!   entry wins.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Datelike, FixedOffset};
use filament_peerloop::access_store::device_id;
use tunlion_objects::{DeviceKey, GrantVerb, Grantee, Object, Target, Verb};

pub(crate) use filament_peerloop::owner_words::{
    ago_words, fingerprint, fingerprint_long, local_tz, moment_words, sentence, span_words, until_words, Names,
};

use crate::owner_proof::{PendingEntry, decode_pending_entry};

/// What [`coalesce`] did for one device: the duplicates it dropped, and the
/// limit kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Merged {
    pub(crate) device: DeviceKey,
    pub(crate) dropped: usize,
    pub(crate) kept_until: Option<u64>,
    /// The entries disagreed on the time limit (not plain repeats).
    pub(crate) limits_differed: bool,
}

/// Is `a` a narrower time limit than `b`? An end is narrower than none. Pure.
fn narrower(a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x < y,
        (Some(_), None) => true,
        _ => false,
    }
}

/// Keep one enrolment per device: the narrowest time limit, and among equal
/// limits the latest queued. Other entries, and entries that do not decode,
/// are kept as they are, in their order. Pure.
pub(crate) fn coalesce(entries: Vec<PendingEntry>) -> (Vec<PendingEntry>, Vec<Merged>) {
    let enrol_of = |e: &PendingEntry| match decode_pending_entry(e).map(|i| i.object) {
        Ok(Object::Enrol { device, until, .. }) => Some((device, until)),
        _ => None,
    };
    // The index kept for each device.
    let mut keep: BTreeMap<DeviceKey, (usize, Option<u64>)> = BTreeMap::new();
    let mut counts: BTreeMap<DeviceKey, (usize, BTreeSet<Option<u64>>)> = BTreeMap::new();
    for (i, e) in entries.iter().enumerate() {
        let Some((dev, until)) = enrol_of(e) else { continue };
        let c = counts.entry(dev).or_default();
        c.0 += 1;
        c.1.insert(until);
        match keep.get(&dev) {
            Some((_, kept)) if narrower(*kept, until) => {}
            _ => {
                keep.insert(dev, (i, until));
            }
        }
    }
    let merged: Vec<Merged> = counts
        .iter()
        .filter(|(_, (n, _))| *n > 1)
        .map(|(dev, (n, limits))| Merged {
            device: *dev,
            dropped: n - 1,
            kept_until: keep[dev].1,
            limits_differed: limits.len() > 1,
        })
        .collect();
    let out = entries
        .into_iter()
        .enumerate()
        .filter(|(i, e)| match enrol_of(e) {
            Some((dev, _)) => keep[&dev].0 == *i,
            None => true,
        })
        .map(|(_, e)| e)
        .collect();
    (out, merged)
}

/// The line that explains a merge. Pure apart from `names`.
pub(crate) fn merged_line(m: &Merged, names: &Names, now: u64, tz: &FixedOffset) -> String {
    let who = names.device(&m.device);
    let times = if m.dropped == 1 { "twice".to_string() } else { format!("{} times", m.dropped + 1) };
    if m.limits_differed {
        format!(
            "{who} was queued {times} with different time limits; the shorter one is kept ({}), and a longer one can be given later.",
            until_words(m.kept_until, now, tz)
        )
    } else {
        format!("{who} was queued {times}; it is kept once.")
    }
}

/// The UTC offset, for tests and goldens.
#[cfg(test)]
pub(crate) fn utc() -> FixedOffset {
    FixedOffset::east_opt(0).expect("zero offset")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_proof::build_pending_entry;

    // Thu 10 Dec 2026 18:00 UTC.
    const NOW: u64 = 1_796_925_600;

    fn named<'a>(pairs: &'a [(DeviceKey, &'a str)]) -> impl Fn(&DeviceKey) -> Option<String> + 'a {
        move |dk| pairs.iter().find(|(k, _)| k == dk).map(|(_, n)| n.to_string())
    }

    fn entry(o: &Object, at: u64) -> PendingEntry {
        let mut e = build_pending_entry(o, [7; 32], Some("dovm".into())).unwrap();
        e.queued_at = Some(at);
        e
    }

    #[test]
    fn the_clock_constant_is_the_day_the_goldens_say() {
        assert_eq!(moment_words(NOW, NOW, &utc()), "Thu 10 Dec 18:00");
        assert_eq!(moment_words(NOW + 30 * 86_400, NOW, &utc()), "Sat 9 Jan 2027 18:00");
    }

    #[test]
    fn spans_read_in_minutes_hours_and_days() {
        assert_eq!(span_words(30), "1 minute");
        assert_eq!(span_words(45 * 60), "45 minutes");
        assert_eq!(span_words(5 * 3600), "5 hours");
        assert_eq!(span_words(7 * 86_400), "7 days");
        assert_eq!(span_words(7 * 86_400 - 600), "7 days");
    }

    #[test]
    fn golden_the_owners_pending_screen() {
        let pixel = [0x81; 32];
        let build = [0xc4; 32];
        let objects = [
            Object::Enrol { device: pixel, until: None, name: None },
            Object::Enrol { device: build, until: Some(NOW + 7 * 86_400), name: None },
            Object::Enrol { device: [0x5e; 32], until: Some(NOW - 3600), name: None },
        ];
        let names = Names::for_objects(objects.iter(), named(&[(pixel, "pixel"), (build, "build-1")]));
        let got: Vec<String> = objects.iter().map(|o| sentence(o, &names, NOW, &utc())).collect();
        assert_eq!(
            got,
            [
                "Make pixel one of your devices, until you remove it",
                "Make build-1 one of your devices, for 7 days, until Thu 17 Dec 18:00",
                "Make a device with no name here (key 5e5e 5e5e 5e5e 5e5e) one of your devices, its time limit passed on Thu 10 Dec 17:00",
            ]
        );
        for line in &got {
            assert!(!line.contains(&device_id(&pixel)) && !line.contains("17969"), "{line}");
        }
    }

    #[test]
    fn golden_two_devices_with_one_name_get_fingerprints() {
        let a = [0x81; 32];
        let b = [0x82; 32];
        let objects = [Object::Freeze { device: a }, Object::Remove { device: b }];
        let names = Names::for_objects(objects.iter(), named(&[(a, "pixel"), (b, "pixel")]));
        assert_eq!(sentence(&objects[0], &names, NOW, &utc()), "Freeze pixel (key 8181 8181): its sessions close everywhere");
        assert_eq!(sentence(&objects[1], &names, NOW, &utc()), "Remove pixel (key 8282 8282) from your mesh for good");
    }

    #[test]
    fn golden_grants_and_exceptions_read_as_sentences() {
        let laptop = [1; 32];
        let server = [2; 32];
        let g = Object::Exception { device: server, subject: laptop, verb: Verb::Shell, until: Some(NOW + 3 * 3600) };
        let names = Names::for_objects([&g], named(&[(laptop, "laptop"), (server, "studio")]));
        assert_eq!(
            sentence(&g, &names, NOW, &utc()),
            "Let laptop open a shell on studio, for 3 hours, until Thu 10 Dec 21:00"
        );
    }

    #[test]
    fn a_device_queued_twice_is_kept_once_with_the_shorter_limit() {
        let pixel = [0x81; 32];
        let build = [0xc4; 32];
        let entries = vec![
            entry(&Object::Enrol { device: pixel, until: None, name: None }, 1),
            entry(&Object::Enrol { device: build, until: Some(NOW + 86_400), name: None }, 2),
            entry(&Object::Enrol { device: pixel, until: Some(NOW + 30 * 86_400), name: None }, 3),
            entry(&Object::Freeze { device: [9; 32] }, 4),
        ];
        let (kept, merged) = coalesce(entries);
        assert_eq!(kept.len(), 3);
        assert_eq!(kept.iter().map(|e| e.queued_at.unwrap()).collect::<Vec<_>>(), [2, 3, 4]);
        assert_eq!(merged, [Merged { device: pixel, dropped: 1, kept_until: Some(NOW + 30 * 86_400), limits_differed: true }]);
        let names = Names::given([(pixel, "pixel".to_string())]);
        assert_eq!(
            merged_line(&merged[0], &names, NOW, &utc()),
            "pixel was queued twice with different time limits; the shorter one is kept (for 30 days, until Sat 9 Jan 2027 18:00), and a longer one can be given later."
        );
    }

    #[test]
    fn equal_limits_keep_the_latest_and_say_so_plainly() {
        let pixel = [0x81; 32];
        let entries = vec![
            entry(&Object::Enrol { device: pixel, until: None, name: None }, 1),
            entry(&Object::Enrol { device: pixel, until: None, name: None }, 2),
        ];
        let (kept, merged) = coalesce(entries);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].queued_at, Some(2));
        assert!(!merged[0].limits_differed);
        let names = Names::given([(pixel, "pixel".to_string())]);
        assert_eq!(merged_line(&merged[0], &names, NOW, &utc()), "pixel was queued twice; it is kept once.");
    }

    #[test]
    fn nothing_to_merge_changes_nothing() {
        let entries = vec![entry(&Object::Enrol { device: [1; 32], until: None, name: None }, 1)];
        let (kept, merged) = coalesce(entries.clone());
        assert_eq!(kept, entries);
        assert!(merged.is_empty());
    }
}
