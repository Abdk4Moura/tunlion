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

use crate::owner_proof::{PendingEntry, decode_pending_entry, describe_object};

/// A short labelled fingerprint: `key 81eb 37bf`. Enough to tell two devices
/// on one screen apart. Pure.
pub(crate) fn fingerprint(dk: &DeviceKey) -> String {
    let h = device_id(dk);
    format!("key {} {}", &h[0..4], &h[4..8])
}

/// A longer fingerprint, for a screen where a person compares the key with
/// another device's screen: `key 81eb 37bf 5045 2ec5`. Pure.
pub(crate) fn fingerprint_long(dk: &DeviceKey) -> String {
    let h = device_id(dk);
    format!("key {} {} {} {}", &h[0..4], &h[4..8], &h[8..12], &h[12..16])
}

/// `3 minutes`, `5 hours`, `7 days`. Rounded to the nearest unit, at least 1. Pure.
pub(crate) fn span_words(secs: u64) -> String {
    let plural = |n: u64, unit: &str| if n == 1 { format!("1 {unit}") } else { format!("{n} {unit}s") };
    if secs < 2 * 3600 {
        plural(secs.div_ceil(60).max(1), "minute")
    } else if secs < 2 * 86_400 {
        plural((secs + 1800) / 3600, "hour")
    } else {
        plural((secs + 43_200) / 86_400, "day")
    }
}

/// `3 hours ago`, `2 days ago`. Pure.
pub(crate) fn ago_words(at: u64, now: u64) -> String {
    format!("{} ago", span_words(now.saturating_sub(at)))
}

/// A moment as a person reads it in `tz`: `Thu 17 Dec 18:00`, with the year
/// only when it is not `now`'s year. Pure.
pub(crate) fn moment_words(at: u64, now: u64, tz: &FixedOffset) -> String {
    let Some(t) = DateTime::from_timestamp(at as i64, 0).map(|t| t.with_timezone(tz)) else {
        return "a date out of range".to_string();
    };
    let this_year = DateTime::from_timestamp(now as i64, 0).map(|n| n.with_timezone(tz).year());
    if this_year == Some(t.year()) {
        t.format("%a %-d %b %H:%M").to_string()
    } else {
        t.format("%a %-d %b %Y %H:%M").to_string()
    }
}

/// A time limit in words: `until you remove it`, `for 7 days, until Thu 17
/// Dec 18:00`, or, once passed, `its time limit passed on Thu 17 Dec 18:00`. Pure.
pub(crate) fn until_words(until: Option<u64>, now: u64, tz: &FixedOffset) -> String {
    match until {
        None => "until you remove it".to_string(),
        Some(t) if t <= now => format!("its time limit passed on {}", moment_words(t, now, tz)),
        Some(t) => format!("for {}, until {}", span_words(t - now), moment_words(t, now, tz)),
    }
}

/// How the sentences name devices: the names this device gave them, and
/// which of them need a fingerprint beside the name.
pub(crate) struct Names {
    names: BTreeMap<DeviceKey, String>,
    shared: BTreeSet<String>,
}

impl Names {
    /// Names for the devices in `objects`, looked up with `name_of`. A name
    /// two different devices share is marked, so both get a fingerprint. Pure
    /// apart from `name_of`.
    pub(crate) fn for_objects<'a>(
        objects: impl IntoIterator<Item = &'a Object>,
        name_of: impl Fn(&DeviceKey) -> Option<String>,
    ) -> Names {
        let mut names = BTreeMap::new();
        for o in objects {
            for dk in devices_in(o) {
                if let Some(n) = name_of(&dk) {
                    names.insert(dk, n);
                }
            }
        }
        let mut seen = BTreeSet::new();
        let mut shared = BTreeSet::new();
        for n in names.values() {
            if !seen.insert(n.clone()) {
                shared.insert(n.clone());
            }
        }
        Names { names, shared }
    }

    /// `pixel`, `pixel (key 81eb 37bf)` when another device here shares the
    /// name, or `a device with no name here (key 81eb 37bf 5045 2ec5)`. Pure.
    pub(crate) fn device(&self, dk: &DeviceKey) -> String {
        match self.names.get(dk) {
            Some(n) if self.shared.contains(n) => format!("{n} ({})", fingerprint(dk)),
            Some(n) => n.clone(),
            None => format!("a device with no name here ({})", fingerprint_long(dk)),
        }
    }
}

fn devices_in(o: &Object) -> Vec<DeviceKey> {
    let mut out = Vec::new();
    match o {
        Object::Enrol { device, .. }
        | Object::Remove { device }
        | Object::Freeze { device }
        | Object::Tag { device, .. }
        | Object::SvcTag { device, .. }
        | Object::Never { device, .. } => out.push(*device),
        Object::Exception { device, subject, .. } => {
            out.push(*device);
            out.push(*subject);
        }
        Object::Grant(g) => {
            if let Grantee::Device(d) = &g.from {
                out.push(*d);
            }
            match &g.target {
                Target::Device(d) | Target::Service(d, _) => out.push(*d),
                _ => {}
            }
        }
        _ => {}
    }
    out
}

fn verb_words(v: &Verb) -> &'static str {
    match v {
        Verb::Files => "send files to",
        Verb::Folders => "open folders on",
        Verb::Shell => "open a shell on",
    }
}

/// One pending change as a sentence. Kinds without a sentence of their own
/// fall back to the short description, which holds no full key. Pure apart
/// from `names`.
pub(crate) fn sentence(o: &Object, names: &Names, now: u64, tz: &FixedOffset) -> String {
    let d = |dk: &DeviceKey| names.device(dk);
    let until = |u: Option<u64>| until_words(u, now, tz);
    let grantee = |g: &Grantee| match g {
        Grantee::Device(dk) => d(dk),
        Grantee::Group(n) => format!("devices in group {n}"),
        Grantee::All => "every device of yours".to_string(),
        Grantee::Mesh(_) => "devices of a linked mesh".to_string(),
    };
    let target = |t: &Target| match t {
        Target::Device(dk) => d(dk),
        Target::All => "all your devices".to_string(),
        Target::Group(n) => format!("devices in group {n}"),
        Target::Service(dk, s) => format!("{s} on {}", d(dk)),
        Target::ServiceGroup(n) => format!("services in group {n}"),
    };
    let text = match o {
        Object::Enrol { device, until: u, .. } => format!("Make {} one of your devices, {}", d(device), until(*u)),
        Object::Remove { device } => format!("Remove {} from your mesh for good", d(device)),
        Object::Freeze { device } => format!("Freeze {}: its sessions close everywhere", d(device)),
        Object::Tag { device, group } => format!("Put {} in group {group}", d(device)),
        Object::SvcTag { device, service, group } => format!("Put {service} on {} in group {group}", d(device)),
        Object::Never { device, verb } => {
            format!("Never let anyone {} {}", verb_words(verb), d(device))
        }
        Object::Exception { device, subject, verb, until: u } => {
            format!("Let {} {} {}, {}", d(subject), verb_words(verb), d(device), until(*u))
        }
        Object::Grant(g) => {
            let what = match &g.verb {
                GrantVerb::Use(v) => format!("{} {}", verb_words(v), target(&g.target)),
                GrantVerb::Connect => format!("connect to {}", target(&g.target)),
                GrantVerb::Route(p) => format!("route {}/{} through {}", p.addr(), p.len(), target(&g.target)),
            };
            format!("Let {} {what}, {}", grantee(&g.from), until(g.until))
        }
        Object::Link { petname, until: u, .. } => format!("Link the mesh {petname}, {}", until(*u)),
        Object::Mesh { until: u, .. } => format!("Set up your mesh, {}", until(*u)),
        Object::AuthKey { groups, expires, .. } => {
            format!("Make a join key for groups {}, {}", groups.join(", "), until(Some(*expires)))
        }
        Object::OwnedKey { name, expires, .. } => {
            format!("Make a join key for your own device {name}, {}", until(Some(*expires)))
        }
        other => describe_object(other),
    };
    crate::access_target::shown(&text)
}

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

/// This machine's time zone offset now, for the sentences.
pub(crate) fn local_tz() -> FixedOffset {
    *chrono::Local::now().offset()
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
        let names = Names { names: [(pixel, "pixel".to_string())].into_iter().collect(), shared: BTreeSet::new() };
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
        let names = Names { names: [(pixel, "pixel".to_string())].into_iter().collect(), shared: BTreeSet::new() };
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
