//! The words an owner reads about a change, one set for every client: a
//! device by the name this device gave it (a short fingerprint when two share
//! one or it has none), a time limit in words, and a sentence for each kind
//! of owner object. The terminal, the app and the desktop all render these;
//! none writes a sentence of its own.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Datelike, FixedOffset};
use tunlion_objects::{
    CredKind, DeviceKey, Grant, GrantVerb, Grantee, Hash, Object, Target, Verb,
};

use crate::access_store::{cred_id, device_id, hash_id};

/// Longest text from an object or a record shown on a screen.
pub const MAX_SHOWN: usize = 120;

/// Text from a signed object or a record, made safe to print: control
/// characters (C0, DEL, C1, so ESC and every CSI or OSC sequence) and
/// bidirectional controls are dropped, and the length is capped. Every string
/// an access screen prints from the store goes through this, because the
/// device or key that signed it may be the one being frozen. Pure.
pub fn shown(s: &str) -> String {
    let bidi = |c: char| matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    let mut out: String = s.chars().filter(|c| !c.is_control() && !bidi(*c)).take(MAX_SHOWN).collect();
    if s.chars().filter(|c| !c.is_control() && !bidi(*c)).count() > MAX_SHOWN {
        out.push_str("...");
    }
    out
}

/// A short labelled fingerprint: `key 81eb 37bf`. Enough to tell two devices
/// on one screen apart. Pure.
pub fn fingerprint(dk: &DeviceKey) -> String {
    let h = device_id(dk);
    format!("key {} {}", &h[0..4], &h[4..8])
}

/// A longer fingerprint, for a screen where a person compares the key with
/// another device's screen: `key 81eb 37bf 5045 2ec5`. Pure.
pub fn fingerprint_long(dk: &DeviceKey) -> String {
    let h = device_id(dk);
    format!("key {} {} {} {}", &h[0..4], &h[4..8], &h[8..12], &h[12..16])
}

/// `3 minutes`, `5 hours`, `7 days`. Rounded to the nearest unit, at least 1. Pure.
pub fn span_words(secs: u64) -> String {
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
pub fn ago_words(at: u64, now: u64) -> String {
    format!("{} ago", span_words(now.saturating_sub(at)))
}

/// A moment as a person reads it in `tz`: `Thu 17 Dec 18:00`, with the year
/// only when it is not `now`'s year. Pure.
pub fn moment_words(at: u64, now: u64, tz: &FixedOffset) -> String {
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
pub fn until_words(until: Option<u64>, now: u64, tz: &FixedOffset) -> String {
    match until {
        None => "until you remove it".to_string(),
        Some(t) if t <= now => format!("its time limit passed on {}", moment_words(t, now, tz)),
        Some(t) => format!("for {}, until {}", span_words(t - now), moment_words(t, now, tz)),
    }
}

/// How the sentences name devices: the names this device gave them, and
/// which of them need a fingerprint beside the name.
pub struct Names {
    names: BTreeMap<DeviceKey, String>,
    shared: BTreeSet<String>,
    /// Each group's name (by its id), where known.
    groups: BTreeMap<tunlion_objects::GroupId, String>,
}

impl Names {
    /// Names given outright (a client that already knows them). Pure.
    pub fn given(pairs: impl IntoIterator<Item = (DeviceKey, String)>) -> Names {
        let names: BTreeMap<DeviceKey, String> = pairs.into_iter().collect();
        let mut seen = BTreeSet::new();
        let shared = names.values().filter(|n| !seen.insert((*n).clone())).cloned().collect();
        Names { names, shared, groups: BTreeMap::new() }
    }

    /// Names for the devices in `objects`, looked up with `name_of`. A name
    /// two different devices share is marked, so both get a fingerprint. Pure
    /// apart from `name_of`.
    pub fn for_objects<'a>(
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
        Names { names, shared, groups: BTreeMap::new() }
    }

    /// The same names, with each group's name (by its id). Pure.
    pub fn with_groups(mut self, groups: BTreeMap<tunlion_objects::GroupId, String>) -> Names {
        self.groups = groups;
        self
    }

    /// A group by its name here, else its short id. Pure.
    pub fn group(&self, g: &tunlion_objects::GroupId) -> String {
        crate::access_store::group_display(&self.groups, g)
    }

    /// `pixel`, `pixel (key 81eb 37bf)` when another device here shares the
    /// name, or `a device with no name here (key 81eb 37bf 5045 2ec5)`. Pure.
    pub fn device(&self, dk: &DeviceKey) -> String {
        match self.names.get(dk) {
            Some(n) if self.shared.contains(n) => format!("{n} ({})", fingerprint(dk)),
            Some(n) => n.clone(),
            None => format!("a device with no name here ({})", fingerprint_long(dk)),
        }
    }
}

pub fn devices_in(o: &Object) -> Vec<DeviceKey> {
    let mut out = Vec::new();
    match o {
        Object::Enrol { device, .. }
        | Object::Remove { device }
        | Object::Freeze { device }
        | Object::Tag { device, .. }
        | Object::Untag { device, .. }
        | Object::SvcTag { device, .. } => out.push(*device),
        Object::Never { who, on, .. } => {
            if let Grantee::Device(d) = who {
                out.push(*d);
            }
            if let Target::Device(d) = on {
                out.push(*d);
            }
        }
        Object::Exception { device, subject, .. } => {
            out.push(*device);
            out.push(*subject);
        }
        Object::Grant(g) | Object::Answer { scope: Some(g), .. } => {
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

/// The accounts a shell grant covers, as the words that follow its target
/// (`" as builder, root"`; nothing when it names none, which is the device's
/// default account). Pure.
pub fn accounts_words(a: &Option<tunlion_objects::Accounts>) -> String {
    match a {
        None => String::new(),
        Some(tunlion_objects::Accounts::Any) => " as any account but root".to_string(),
        Some(tunlion_objects::Accounts::Named(v)) => format!(" as {}", v.join(", ")),
    }
}

/// What a verb lets its holder do, as an action ("send files"). The one place
/// these three are spelled: the sentences that follow ("... to", "... on") and
/// the cards and grant lines all build on it.
pub fn verb_action(v: &Verb) -> &'static str {
    match v {
        Verb::Files => "send files",
        Verb::Folders => "open folders",
        Verb::Shell => "open a shell",
    }
}

/// The action with the word that joins it to a device: "send files to".
pub fn verb_words(v: &Verb) -> String {
    let joint = match v {
        Verb::Files => "to",
        Verb::Folders | Verb::Shell => "on",
    };
    format!("{} {joint}", verb_action(v))
}

/// A capability named for a person: `shell` is owner-equivalent and says so;
/// every other one is its own name.
pub fn capability_name(cap: &str) -> String {
    match cap {
        "shell" => "OWNER-EQUIVALENT shell (can act as you)".to_string(),
        other => other.to_string(),
    }
}

/// The capabilities an enrolment carries, as one line.
pub fn capability_summary(caps: &[String]) -> String {
    caps.iter().map(|c| capability_name(c)).collect::<Vec<_>>().join(", ")
}

/// Who a grant is from, in words. Pure apart from `names`.
pub fn grantee_words(g: &Grantee, names: &Names) -> String {
    match g {
        Grantee::Device(dk) => names.device(dk),
        Grantee::Group(n) => format!("devices in group {}", names.group(n)),
        Grantee::All => "every member of your mesh".to_string(),
        Grantee::Mesh(_) => "devices of a linked mesh".to_string(),
        Grantee::Default => "devices in no group".to_string(),
        Grantee::Pattern(p) => format!("devices and groups named {p}"),
    }
}

/// What a grant is on, in words. Pure apart from `names`.
pub fn target_words(t: &Target, names: &Names) -> String {
    match t {
        Target::Device(dk) => names.device(dk),
        Target::All => "all your devices".to_string(),
        Target::Group(n) => format!("devices in group {}", names.group(n)),
        Target::Service(dk, s) => format!("{s} on {}", names.device(dk)),
        Target::ServiceGroup(n) => format!("services in group {}", names.group(n)),
        Target::Default => "your devices in no group".to_string(),
        Target::Pattern(p) => format!("devices and groups named {p}"),
    }
}

/// A grant's verb as `grant` takes it on the command line (`files`,
/// `folders`, `shell`, `connect`, `route:<cidr>`). Pure.
pub fn grant_verb_name(v: &tunlion_objects::GrantVerb) -> String {
    use tunlion_objects::GrantVerb;
    match v {
        GrantVerb::Use(Verb::Files) => "files".into(),
        GrantVerb::Use(Verb::Folders) => "folders".into(),
        GrantVerb::Use(Verb::Shell) => "shell".into(),
        GrantVerb::Connect => "connect".into(),
        GrantVerb::Route(p) => format!("route:{}/{}", p.addr(), p.len()),
        GrantVerb::Run { account, .. } => format!("run:{account}"),
    }
}

/// What approving a run does, for the line that warns. Pure.
pub fn run_warning(account: &str, target: &str) -> String {
    if account == "root" {
        format!("it runs as root: it can change anything on {target}")
    } else {
        format!("it runs as {account}, with all that account can do on {target}")
    }
}

/// The script as an approver reads it: every line, marked so that nothing in
/// it reads as a line of the surface around it. Pure.
pub fn script_lines(script: &str) -> Vec<String> {
    script.lines().map(|l| format!("| {l}")).collect()
}

/// The script's SHA-256 as shown. Pure.
pub fn script_digest_words(script: &str) -> String {
    format!("SHA-256 {}", hex::encode(tunlion_objects::script_sha256(script)))
}

/// One pending change as a sentence. Kinds without a sentence of their own
/// fall back to the short description, which holds no full key. Pure apart
/// from `names`.
pub fn sentence(o: &Object, names: &Names, now: u64, tz: &FixedOffset) -> String {
    let d = |dk: &DeviceKey| names.device(dk);
    let until = |u: Option<u64>| until_words(u, now, tz);
    let grantee = |g: &Grantee| grantee_words(g, names);
    let target = |t: &Target| target_words(t, names);
    let text = match o {
        Object::Enrol { device, until: u, .. } => format!("Make {} one of your devices, {}", d(device), until(*u)),
        Object::Remove { device } => format!("Remove {} from your mesh for good", d(device)),
        Object::Freeze { device } => format!("Freeze {}: its sessions close everywhere", d(device)),
        Object::Tag { device, group, .. } => format!("Put {} in group {}", d(device), names.group(group)),
        Object::Untag { device, group, .. } => format!("Take {} out of group {}", d(device), names.group(group)),
        Object::GroupMake { name, .. } => format!("Make the group {name}"),
        Object::GroupRename { group, name, .. } => format!("Rename group {} to {name}", names.group(group)),
        Object::SvcTag { device, service, group } => format!("Put {service} on {} in group {}", d(device), names.group(group)),
        Object::Never { who, verb, on } => {
            format!("Never let {} {} {}", grantee(who), verb_words(verb), target(on))
        }
        Object::Exception { device, subject, verb, until: u } => {
            format!("Let {} {} {}, {}", d(subject), verb_words(verb), d(device), until(*u))
        }
        // An approval of one run reads with everything that will run.
        Object::Answer { scope: Some(Grant { from, verb: GrantVerb::Run { account, script }, target: on, until: end, .. }), .. } => {
            let on = target(on);
            let mut lines = vec![
                shown(&format!("{}, once, before {}", crate::request_words::run_words(&grantee(from), account, &on), until(*end))),
                script_digest_words(script),
            ];
            // Never clipped: the script is plain text (`run_script_ok`), and
            // what is confirmed is all of it.
            lines.extend(script_lines(script));
            lines.push(shown(&run_warning(account, &on)));
            return lines.join("\n      ");
        }
        Object::Grant(g) => {
            let what = match &g.verb {
                GrantVerb::Use(v) => format!("{} {}{}", verb_words(v), target(&g.target), accounts_words(&g.accounts)),
                GrantVerb::Connect => format!("connect to {}", target(&g.target)),
                GrantVerb::Route(p) => format!("route {}/{} through {}", p.addr(), p.len(), target(&g.target)),
                GrantVerb::Run { account, script } => {
                    format!("run the script {} as {account} on {} once", script_digest_words(script), target(&g.target))
                }
            };
            format!("Let {} {what}, {}", grantee(&g.from), until(g.until))
        }
        Object::Link { petname, until: u, .. } => format!("Link the mesh {petname}, {}", until(*u)),
        Object::Mesh { until: u, .. } => format!("Set up your mesh, {}", until(*u)),
        Object::AuthKey { groups, expires, .. } => {
            format!(
                "Make a join key for groups {}, {}",
                groups.iter().map(|g| names.group(g)).collect::<Vec<_>>().join(", "),
                until(Some(*expires))
            )
        }
        Object::OwnedKey { name, expires, .. } => {
            format!("Make a join key for your own device {name}, {}", until(Some(*expires)))
        }
        other => describe_object(other),
    };
    shown(&text)
}


/// A fixed UTC offset in minutes (what an app knows of its time zone). Pure.
pub fn offset_minutes(minutes: i32) -> FixedOffset {
    FixedOffset::east_opt(minutes.clamp(-1439, 1439) * 60).expect("clamped offset")
}

/// This machine's time zone offset now, for the sentences.
pub fn local_tz() -> FixedOffset {
    *chrono::Local::now().offset()
}


pub fn describe_object(obj: &Object) -> String {
    shown(&describe_object_raw(obj))
}

pub fn describe_object_raw(obj: &Object) -> String {
    let short_dev = |dk: &DeviceKey| -> String {
        let h = device_id(dk);
        h[..8].to_string()
    };
    let short_hash = |h: &Hash| -> String {
        let s = hash_id(h);
        s[..10].to_string()
    };
    let fmt_grantee = |g: &Grantee| -> String {
        match g {
            Grantee::Device(d) => short_dev(d),
            Grantee::Group(g) => format!("group:{}", crate::access_store::group_id(g)),
            Grantee::All => "everyone".to_string(),
            Grantee::Mesh(m) => format!("mesh:{}", short_hash(m)),
            Grantee::Default => "@default".to_string(),
            Grantee::Pattern(p) => p.clone(),
        }
    };
    let fmt_target = |t: &Target| -> String {
        match t {
            Target::Device(d) => short_dev(d),
            Target::All => "all-devices".to_string(),
            Target::Group(g) => format!("group:{}", crate::access_store::group_id(g)),
            Target::Service(d, svc) => format!("{}/{svc}", short_dev(d)),
            Target::ServiceGroup(g) => format!("svcgroup:{}", crate::access_store::group_id(g)),
            Target::Default => "@default".to_string(),
            Target::Pattern(p) => p.clone(),
        }
    };
    let fmt_verb = |v: &GrantVerb| -> String {
        match v {
            GrantVerb::Use(Verb::Files) => "files".to_string(),
            GrantVerb::Use(Verb::Folders) => "folders".to_string(),
            GrantVerb::Use(Verb::Shell) => "shell".to_string(),
            GrantVerb::Connect => "connect".to_string(),
            GrantVerb::Route(p) => format!("route:{}/{}", p.addr(), p.len()),
            GrantVerb::Run { account, script } => format!("run {} as {account}", script_digest_words(script)),
        }
    };
    let fmt_until = |u: Option<u64>| -> String {
        match u {
            Some(ts) => format!("until {ts}"),
            None => "until revoked".to_string(),
        }
    };
    match obj {
        Object::Genesis { cred } => format!("genesis {} ({})", cred.label, cred_kind_name(cred.kind)),
        Object::Mesh { window, until } => {
            format!("mesh window {window}s ({})", fmt_until(*until))
        }
        Object::MeshName { name, .. } => format!("name this mesh '{name}' (devices answer as <device>.{name})"),
        Object::CredAdd { cred } => format!("add credential {} ({})", cred.label, cred_kind_name(cred.kind)),
        Object::CredRm { key, keep } if keep.is_empty() => format!("remove credential {}", cred_id(key)),
        Object::CredRm { key, keep } => format!(
            "remove credential {}, keeping {}",
            cred_id(key),
            keep.iter().map(cred_id).collect::<Vec<_>>().join(", ")
        ),
        // The full key: the person confirming compares it with the joining
        // device's own screen.
        Object::Enrol { device, until, name } => match name {
            Some(n) => format!("enrol {} as {n} ({})", device_id(device), fmt_until(*until)),
            None => format!("enrol {} ({})", device_id(device), fmt_until(*until)),
        },
        Object::Rename { device, name, .. } => format!("rename {} to {name}", device_id(device)),
        Object::Remove { device } => format!("remove device {} (permanent)", device_id(device)),
        Object::Freeze { device } => format!("freeze {} (its sessions close everywhere)", device_id(device)),
        Object::Unfreeze { freeze } => format!("unfreeze {}", short_hash(freeze)),
        Object::Tag { device, group, .. } => format!("tag {} in group {}", short_dev(device), crate::access_store::group_id(group)),
        Object::Untag { device, group, .. } => {
            format!("untag {} from group {}", short_dev(device), crate::access_store::group_id(group))
        }
        Object::GroupMake { group, name } => format!("make group {} named {name}", crate::access_store::group_id(group)),
        Object::GroupRename { group, name, .. } => format!("rename group {} to {name}", crate::access_store::group_id(group)),
        Object::SvcTag { device, service, group } => {
            format!("tag service {}/{service} in group {}", short_dev(device), crate::access_store::group_id(group))
        }
        Object::Link { mesh, petname, until } => {
            format!("link mesh {petname} ({}, {})", short_hash(mesh), fmt_until(*until))
        }
        Object::Grant(g) => format!(
            "allow {} -> {} on {} ({})",
            fmt_grantee(&g.from),
            fmt_verb(&g.verb),
            fmt_target(&g.target),
            fmt_until(g.until)
        ),
        // A revoke names a grant or an allowance by hash; the object alone
        // does not say which.
        Object::Revoke { grant } => format!("revoke grant or allowance {}", short_hash(grant)),
        Object::Never { who, verb, on } => {
            let v = match verb {
                Verb::Files => "files",
                Verb::Folders => "folders",
                Verb::Shell => "shell",
            };
            let on = match on {
                // The full key: the person confirming compares it.
                Target::Device(d) => device_id(d),
                t => fmt_target(t),
            };
            format!("never {} {v} on {on}", fmt_grantee(who))
        }
        Object::Exception { device, subject, verb, until } => {
            let v = match verb {
                Verb::Files => "files",
                Verb::Folders => "folders",
                Verb::Shell => "shell",
            };
            let end = until.map_or_else(|| "until revoked".to_string(), |t| format!("until {t}"));
            format!("allow {v} on {} for {} {end}", short_dev(device), short_dev(subject))
        }
        Object::AuthKey { key_id, groups, uses, expires, ephemeral, .. } => format!(
            "create join key {} (groups [{}], uses {:?}, expires {expires}, ephemeral={ephemeral})",
            hex::encode(key_id),
            groups.iter().map(crate::access_store::group_id).collect::<Vec<_>>().join(","),
            uses
        ),
        Object::OwnedKey { key_id, name, expires, .. } => format!(
            "create join key {} for one of your own devices named {name} (1 use, expires {expires})",
            hex::encode(key_id)
        ),
        Object::KeyRevoke { key_id, at } => {
            format!("revoke join key {} at {at}", hex::encode(key_id))
        }
        Object::Answer { request, scope } => match scope {
            Some(g) => format!("approve request {} ({})", short_hash(request), fmt_verb(&g.verb)),
            None => format!("decline request {}", short_hash(request)),
        },
        other => format!("{}", other.kind().name()),
    }
}

pub fn cred_kind_name(k: CredKind) -> &'static str {
    match k {
        CredKind::Passkey => "passkey",
        CredKind::Phrase => "phrase",
        CredKind::Device => "device",
    }
}


#[cfg(test)]
mod run_tests {
    use super::*;

    /// Confirming a queued run approval shows what will run: every line of the
    /// script, not only its digest.
    #[test]
    fn a_queued_run_approval_reads_with_the_whole_script() {
        let last = "x".repeat(600);
        let script = &format!("apt-get update\nrm -rf /tmp/x\n{last}\n");
        let answer = Object::Answer {
            request: [7; 32],
            scope: Some(Grant {
                accounts: None,
                intro: None,
                from: Grantee::Device([1; 32]),
                verb: GrantVerb::Run { account: "root".into(), script: script.into() },
                target: Target::Device([2; 32]),
                until: Some(4600),
            }),
        };
        let names = Names::for_objects([&answer], |d| Some(if d[0] == 1 { "agent" } else { "vps" }.to_string()));
        let text = sentence(&answer, &names, 1000, &FixedOffset::east_opt(0).expect("utc"));
        for part in ["run a script as root on vps", &script_digest_words(script), "| apt-get update", "| rm -rf /tmp/x", &format!("\n      | {last}\n"), "it runs as root", "agent asks"] {
            assert!(text.contains(part), "{part}: {text}");
        }
    }
}
