//! Wire types of the CLI's JSON lines that the desktop app reads.
//!
//! SELF-CONTAINED: this file uses `serde` and `std` only, and nothing else
//! from the CLI (no `crate::`, no `super::`). A desktop crate includes it by
//! path, `#[path = "../../cli/src/api_types.rs"] mod api_types;`, so it must
//! compile on its own. `api_types_tests::the_file_stays_self_contained`
//! enforces that; its golden tests live there too, outside this file.
//!
//! `requests --json`, `status --json` (its `daemon`) and the daemon's version
//! record are these types, written by the CLI and read by the tray, the
//! popover and the window, so the two ends cannot drift apart silently: a
//! change here is a change to the wire, and the golden tests say exactly
//! which bytes it changes.
//!
//! Field order is alphabetical in every struct, as `serde_json::json!` maps
//! sort their keys.
#![allow(dead_code)]

use serde::{Deserialize, Serialize};

/// The version of these lines. Bumped when one loses or changes a field;
/// adding an optional field does not bump it. It is sent in `requests
/// --json` and the daemon's version record, so a reader can refuse a line it
/// does not understand instead of misreading it.
pub const API_VERSION: u32 = 1;

/// One ask that waits on this device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ask {
    /// The length a one-click Accept grants ([`accept_window`]), as a
    /// `--for` value; null when the owner must pick one (the ask named a
    /// length that is not plain or is longer than 30 days). Every surface
    /// shows and sends this one value. Absent (not null) from an older CLI.
    #[serde(default)]
    pub accept: Option<String>,
    pub ago: String,
    pub capability: String,
    pub id: u64,
    pub peer: String,
    /// The window it asked for (`1h`, `3d`, `never`); absent when it named none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wants: Option<String>,
}

impl Ask {
    /// An ask row, with the length its Accept grants filled in by the rule.
    pub fn new(ago: String, capability: String, id: u64, peer: String, wants: Option<String>) -> Ask {
        Ask { accept: accept_window(wants.as_deref()), ago, capability, id, peer, wants }
    }
}

/// The length an Accept grants when the ask named none: 1 hour.
pub const DEFAULT_ACCEPT: &str = "1h";

/// The longest a default or one-click Accept grants: 30 days. Longer is
/// always the owner's explicit pick.
pub const MAX_ONE_CLICK_SECS: u64 = 30 * 86400;

/// THE rule for how long an approved ask lasts unless the owner picks a
/// length (#881, with #884's one-click cap): what the device asked for, when
/// that is a plain length ([`valid_duration`]) of at most 30 days; 1 hour when
/// it named none, or asked for no end (no end is only ever its own confirmed
/// choice, `--for never`). `None` when it asked for anything else (a length in
/// seconds, past 30 days, or malformed): then the owner picks the length, and
/// nothing grants more than was asked on its own. Never the device record's
/// end either: a grant ends when this says, or earlier.
///
/// Every surface uses it: `requests approve` with no `--for`, the window
/// and the tray popover (through the [`Ask::accept`] field of the rows they
/// read), the tray menu and its notifications. `wants` is the wire word
/// (`1h`, `3d`, `90s`, `never`). Pure.
pub fn accept_window(wants: Option<&str>) -> Option<String> {
    match wants.map(str::trim) {
        None | Some("") | Some("never") => Some(DEFAULT_ACCEPT.to_string()),
        Some(w) if valid_duration(w) && length_secs(w).is_some_and(|s| s <= MAX_ONE_CLICK_SECS) => Some(w.to_string()),
        _ => None,
    }
}

/// The shape of a plain `--for` length: 1 to 5 digits with no
/// leading zero, then m, h, d or w. Pure.
pub fn valid_duration(d: &str) -> bool {
    let (num, unit) = d.split_at(d.len().saturating_sub(1));
    !num.is_empty()
        && num.len() <= 5
        && !num.starts_with('0')
        && num.bytes().all(|b| b.is_ascii_digit())
        && matches!(unit, "m" | "h" | "d" | "w")
}

/// A length an approve takes: [`valid_duration`], at most a year (the
/// longest an ask may carry). Pure.
pub fn valid_length(d: &str) -> bool {
    valid_duration(d) && length_secs(d).is_some_and(|s| s <= 365 * 86400)
}

/// A length (`30m`, `1h`, `3d`, `2w`) in seconds. Pure.
pub fn length_secs(d: &str) -> Option<u64> {
    let (num, unit) = d.split_at(d.len().saturating_sub(1));
    let n: u64 = num.parse().ok()?;
    let mul = match unit {
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        "w" => 7 * 86400,
        _ => return None,
    };
    n.checked_mul(mul).filter(|s| *s > 0)
}

/// `1h` -> `1 hour`, `3d` -> `3 days`; anything else as given. Pure.
pub fn dur_words(w: &str) -> String {
    if !valid_duration(w) {
        return w.to_string();
    }
    let (n, unit) = w.split_at(w.len() - 1);
    let word = match unit {
        "m" => "minute",
        "h" => "hour",
        "d" => "day",
        _ => "week",
    };
    format!("{n} {word}{}", if n == "1" { "" } else { "s" })
}

/// The card's usual lengths, in order (owner decision A): 1 hour, today,
/// 7 days, 30 days.
pub const CARD_USUAL: [(&str, &str); 4] = [("1h", "1 hour"), ("today", "Today"), ("7d", "7 days"), ("30d", "30 days")];

/// Every length a card offers for an ask that wants `wants`, as (value,
/// label) pairs, and so the only lengths any answer may grant: the usual
/// four, with the one-click length ([`accept_window`]) first when it is not
/// one of them, else the asked length "(asked)" when it is a plain length
/// of at most a year ([`valid_length`]). Never "no end". The one rule for
/// the CLI card, the window and the popover (the desktop's
/// `length::lengths`). Pure.
pub fn card_lengths(wants: Option<&str>) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = CARD_USUAL.iter().map(|(v, l)| (v.to_string(), l.to_string())).collect();
    let first = match accept_window(wants) {
        Some(w) => Some((w.clone(), dur_words(&w))),
        None => wants.filter(|w| valid_length(w)).map(|w| (w.to_string(), format!("{} (asked)", dur_words(w)))),
    };
    if let Some(f) = first.filter(|(v, _)| !out.iter().any(|(u, _)| u == v)) {
        out.insert(0, f);
    }
    out
}

// ---------------------------------------------------------------------------
// `tunlion requests --json`

/// One signed request (a `Request` object, answered by a signed `Answer`),
/// as `requests --json` lists it in `access_requests`: every request this
/// device can answer while it is open, and every request this device asked
/// until it expires, whatever its state (the asker's waiting line reads its
/// state here). One shape for the CLI card, the window and the popover; the
/// rules behind each field are docs/requests-contract.md. Every field reads
/// as its default when absent, so a reader takes a line from an older CLI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessRequest {
    /// The length one click grants (`accept_window(wants)`), a `--for`
    /// value; null when the person must pick (the asked length is not plain
    /// or is longer than 30 days). The same rule as [`Ask::accept`].
    pub accept: Option<String>,
    /// This device is the target: it answers with its own device key.
    pub answer_here: bool,
    /// Who asks: the asking device's name as this device files it.
    pub asker: String,
    /// When it stops being answerable, Unix seconds: made + 24 h, or + 1 h
    /// for a shell ask.
    pub expires: u64,
    /// The request's hash, hex: what `requests approve` and `requests deny`
    /// take, and what an answer names.
    pub id: String,
    /// When it was made (its signed `at`, never later than first held),
    /// Unix seconds.
    pub made: u64,
    /// This device asked it: the asker's side (the waiting line; Esc, or
    /// `requests deny` here, withdraws it).
    pub mine: bool,
    /// The asker's note, one short line; null when none.
    pub note: Option<String>,
    /// A live owner key of the target's owner is held on this device: it can
    /// answer as the owner with one touch (the owner's own devices only).
    pub owner_here: bool,
    /// Where the card is (`requests::route` with nothing at hand: the one
    /// touch, if any, already happened on the asker's device).
    pub route: RouteTo,
    /// `open`, `accepted`, `declined`, `withdrawn`, `expired` or `stale`.
    pub state: String,
    /// Which device it is about, by name.
    pub target: String,
    /// The end it asked for, Unix seconds; null for an ask with no end.
    pub until: Option<u64>,
    /// What: `files`, `folders` or `shell` (the wire word; the card words it).
    pub verb: String,
    /// The asked length as a `--for` word (`3d`, `never`): the `wants` that
    /// `accept_window` and the desktop's `length::lengths` take.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wants: Option<String>,
}

/// Where a signed request's card is: `requests::Route` on the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteTo {
    /// The device that has the card, by name; null when refused.
    pub device: Option<String>,
    /// `one_touch`, `target_person`, `primary` or `refused` (lockdown).
    pub to: String,
}

/// How many of your own devices this one knows (active, not cut off or
/// ended, and not a temporary box such as a CI lease), and how many are
/// online. A device with none of its own counts the ones it paired. `online`
/// is null when no daemon answered, so nobody can say: never a guessed zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCounts {
    pub online: Option<u32>,
    pub total: u32,
}

/// A device whose access here ends within the next 7 days: the EARLIEST end
/// among its capabilities' own ends and the end of all its access (an
/// invitation's deadline).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndingSoon {
    /// The capability that ends at `ends`; absent when all of the device's
    /// access ends then (its invitation's deadline).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap: Option<String>,
    /// What it may use here now, in the CLI's capability names.
    pub caps: Vec<String>,
    /// When its access (or `cap`) here ends, in Unix seconds.
    pub ends: u64,
    pub name: String,
}

/// How long before an end the owner gets a heads-up (the tray's "ends in 10
/// min · Extend"), and the requester a warning when it uses the capability.
pub const HEADS_UP_SECS: u64 = 15 * 60;

impl EndingSoon {
    /// Does this end warrant a heads-up at `now`? Pure.
    pub fn heads_up(&self, now: u64) -> bool {
        self.ends > now && self.ends - now <= HEADS_UP_SECS
    }
}

/// The one line `tunlion requests --json` prints: the asks waiting on this
/// device, how many devices are online, and whose access ends soon. Read from
/// this device's own stores, so it answers with or without a daemon and on
/// every platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestsReport {
    /// Signed requests ([`AccessRequest`]); absent when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access_requests: Vec<AccessRequest>,
    pub api_version: u32,
    /// Asks waiting on you, newest last (as `tunlion requests` lists them).
    pub asks: Vec<Ask>,
    pub devices: DeviceCounts,
    /// Soonest first.
    pub ending_soon: Vec<EndingSoon>,
    pub ok: bool,
    pub verb: String,
}

// ---------------------------------------------------------------------------
// The running daemon's version: `up.version`, and `status --json`'s `daemon`

/// What identifies an executable file on disk. A rebuilt or reinstalled
/// binary at the same path differs in at least one of these. `created` is
/// null where the filesystem keeps no creation time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExeId {
    /// Creation time, Unix seconds.
    pub created: Option<u64>,
    /// Device and inode of the file, where the platform has them (unix).
    /// Absent in a record written by an older build; then they are not
    /// compared.
    #[serde(default)]
    pub dev: Option<u64>,
    #[serde(default)]
    pub ino: Option<u64>,
    pub len: u64,
    /// Modification time, Unix seconds.
    pub mtime: u64,
}

/// `up.version`, written beside `up.pid` when `tunlion up` starts and removed
/// when it stops cleanly: which build the daemon is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonRecord {
    pub api_version: u32,
    /// The executable it started from, canonical.
    pub exe: String,
    /// That file's identity when it started; null if it could not be read.
    pub exe_id: Option<ExeId>,
    pub pid: u32,
    /// The git commit it was built from (short), or `dev`.
    pub sha: String,
    pub version: String,
}

/// `status --json`'s `daemon`: present only when the daemon that wrote
/// `up.version` is the one running now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub api_version: u32,
    /// The version installed at the daemon's executable path, when known.
    pub installed_version: Option<String>,
    pub pid: u32,
    pub sha: String,
    /// The file the daemon started from was replaced or deleted since: it
    /// runs an older binary than the one installed.
    pub stale_binary: bool,
    /// What restarts it: `systemd`, `launchd`, `windows-logon`, or null when
    /// it was not installed with `tunlion up --install`.
    pub supervised: Option<String>,
    /// The version it runs.
    pub version: String,
}
