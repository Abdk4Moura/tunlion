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
    /// The asker as `devices` lists it (`device_names::shown`: a join-key
    /// member by its link name, never its key); absent when not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asker_name: Option<String>,
    /// The asker's relation to the owner (`your_device`, `person`, `guest`),
    /// the core's one decision (`access_store::asker_kind_here`), as a signed
    /// request's `asker_kind`; absent when this device holds no access store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asker_kind: Option<String>,
}

impl Ask {
    /// An ask row, with the length its Accept grants filled in by the rule.
    pub fn new(ago: String, capability: String, id: u64, peer: String, wants: Option<String>) -> Ask {
        Ask { accept: accept_window(wants.as_deref()), ago, capability, id, peer, wants, asker_name: None, asker_kind: None }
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
/// device can answer while it is pending, and every request this device
/// asked until it expires, whatever its status (the asker's waiting line
/// reads it here). One shape for the CLI card, the window and the popover.
/// The field names and meanings are the requests UX spec's (section 1);
/// where each comes from is docs/protocol/requests.md. Every field reads as
/// its default when absent, so a reader takes a line from an older CLI.
///
/// Names: a device or person this device has no name for is shown as
/// `a device` (or `someone`), never as a key or a fingerprint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessRequest {
    /// The length one click grants (`accept_window(wants)`), a `--for`
    /// value; null when the person must pick. The same rule as [`Ask::accept`].
    pub accept: Option<String>,
    /// The device a counted answer came from, when it was not this one.
    pub answered_on: Option<String>,
    /// How this device may approve it (`requests::approve_with`, the core's
    /// rule): `device_key` (it is the target and answers with its own key),
    /// `owner_proof`, or `owner_proof_rank2` (an exit: a passkey, Touch ID or
    /// the phrase). Absent: this device cannot approve it. Clients render
    /// this; none decides it from `capability` or `target_is_here`.
    pub approve_with: Option<String>,
    /// A root shell. Always false: no signed object carries it yet.
    pub as_root: bool,
    /// When it was made: the request's signed `at`, Unix seconds.
    pub asked_at: u64,
    /// The asking device's name here.
    pub asker_device: String,
    /// `your_device`, `person` or `guest`.
    pub asker_kind: String,
    /// The person's name for a person or guest, the device name for your
    /// own device.
    pub asker_name: String,
    /// What: `files`, `folders` or `shell`; `route` to use the target's
    /// network (`network`), or `exit` to use the target as exit node.
    pub capability: String,
    /// `asked_at` + the ask's TTL (1 h when it includes a shell, else 24 h).
    pub expires_at: u64,
    /// The signed end of an accepted request.
    pub granted_until: Option<u64>,
    /// The device that has the card; null when refused.
    pub holder_device: Option<String>,
    /// The holder belongs to the asker's own owner.
    pub holder_is_mine: bool,
    /// Whether the holder is online; null when unknown.
    pub holder_online: Option<bool>,
    /// The holder's owner's name, when the holder is someone else's and the
    /// name is known.
    pub holder_owner_name: Option<String>,
    /// The asker already holds this capability on the target until then.
    pub holds_until: Option<u64>,
    /// This device asked it: the asker's side (the waiting line; Esc, or
    /// `requests deny` here, withdraws it).
    pub mine: bool,
    /// For a `route` or `exit` ask: the prefix asked through the target
    /// (`192.168.1.0/24`, `0.0.0.0/0`). Absent for a device verb.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// The asker's note, one short line, verbatim.
    pub note: Option<String>,
    /// `touchid_unavailable`, `windows_hello_unavailable` or
    /// `passkey_missing`: the first proof exists but cannot run now.
    pub proof_unavailable: Option<String>,
    /// The credentials at hand here that can sign this answer as the owner,
    /// in `requests::one_touch_order` (owner key first, then passkey):
    /// `owner_key_touchid`, `owner_key_windows_hello`, `owner_key_file`,
    /// `passkey`. Never the phrase. Empty: this device cannot answer as the
    /// owner.
    pub proofs: Vec<String>,
    /// The request's hash, 64 hex digits: what `requests approve` and `deny`
    /// take, and what an answer names.
    pub request_id: String,
    /// `one_touch`, `target_person`, `primary` or `refused_lockdown`.
    pub route: String,
    /// `pending`, `accepted`, `declined`, `withdrawn`, `expired` or
    /// `superseded`.
    pub status: String,
    /// The target device's name here.
    pub target: String,
    /// Whether the target has no live acceptance UI; null when unknown
    /// (which routes as headless).
    pub target_headless: Option<bool>,
    /// The target is this device.
    pub target_is_here: bool,
    /// The target is in lockdown (always false until W6).
    pub target_lockdown: bool,
    /// The asked length as a `--for` word (`3d`, `never`), from `until -
    /// at`: the `wants` that `accept_window` and `card_lengths` take.
    pub wants: Option<String>,
}

/// Whether a request puts a card on this device: still pending, not refused
/// (`refused`), not this device's own ask (`mine`, its waiting line), and
/// approvable here as `approve_with` says: with this device's key, or as the
/// owner with a proof at hand (`proofs`, the phone among them). The one rule
/// the window, the popover and the tray read; who may approve is the core's
/// (`approve_with`), never re-decided from the verb. Pure.
pub fn card_here(pending: bool, refused: bool, mine: bool, approve_with: Option<&str>, proofs: &[String]) -> bool {
    let approves = match approve_with {
        Some("device_key") => true,
        Some(_) => !proofs.is_empty(),
        None => false,
    };
    pending && !refused && !mine && approves
}

/// The card's kind for `approve_with`: 0 when this device answers with its
/// own key, 2 when the owner answers with proof. Pure.
pub fn card_kind(approve_with: Option<&str>) -> i32 {
    if approve_with == Some("device_key") { 0 } else { 2 }
}

impl AccessRequest {
    /// [`card_here`] for this row.
    pub fn card_here(&self) -> bool {
        card_here(self.status == "pending", self.route == "refused_lockdown", self.mine, self.approve_with.as_deref(), &self.proofs)
    }
}

/// How many of your own devices this one knows (active, not cut off or
/// ended, and not a temporary box such as a CI lease), and how many are
/// online. A device with none of its own has a headline of 0: it never borrows
/// the paired devices' count (they are `paired`). `online` is null when no
/// daemon answered, so nobody can say: never a guessed zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCounts {
    pub online: Option<u32>,
    /// The devices paired with this one (not its owner's own), counted beside
    /// the headline and shown under their own label.
    #[serde(default)]
    pub paired: Tally,
    /// Temporary guests (a lease, a runner), counted beside the headline.
    #[serde(default)]
    pub temporary: Tally,
    pub total: u32,
}

/// Devices of one kind: how many, and how many are online (null: unknown).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    pub online: Option<u32>,
    pub total: u32,
}

impl DeviceCounts {
    /// The other kinds, each under its own label: "2 paired · 3 temporary".
    /// Empty when there are none. The headline never includes them.
    pub fn others_words(&self) -> String {
        let mut parts = vec![];
        if self.paired.total > 0 {
            parts.push(format!("{} paired", self.paired.total));
        }
        if self.temporary.total > 0 {
            parts.push(format!("{} temporary", self.temporary.total));
        }
        parts.join(" · ")
    }

    /// Only the headline (the owner's own devices), the rest empty.
    pub fn own(online: Option<u32>, total: u32) -> Self {
        DeviceCounts { online, paired: Tally::default(), temporary: Tally::default(), total }
    }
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
    /// The device's key (hex), from its `devices --json` row: how a client
    /// finds that device's grants (`grants --json` `access.device`) without
    /// matching names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The end "Extend 1 hour" gives it (`grant_cmd::access_here`, the
    /// one decision); absent when Extend cannot move it (no end, or it
    /// already ends with the code pairing it rests on). A client draws
    /// Extend only when it is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extends_to: Option<u64>,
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
    /// This device's own open or just-closed asks to the owner's phone
    /// ("Ask my phone"); absent when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owner_asks: Vec<OwnerAskRow>,
    /// A phone can receive an ask from this device now, with or without a
    /// request waiting. Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub phone_available: bool,
    pub verb: String,
}

/// One of this device's asks to the owner's phone, for `requests --json`
/// (design spec 10.5, 10.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerAskRow {
    /// The ask's hash, 64 hex digits: what `requests deny` takes to
    /// withdraw it.
    pub ask_id: String,
    /// The two-digit number the person matches on the phone.
    pub number: u8,
    pub phones: Vec<String>,
    /// `waiting`, `seen`, `accepted`, `declined`, `expired` or `withdrawn`.
    pub state: String,
    /// For `declined`: `declined`, `wrong_number`, `cannot_show`,
    /// `key_not_counting` or `key_unusable`.
    pub reason: Option<String>,
    /// The CLI's live line (its words at a terminal).
    pub line: String,
    pub second_line: Option<String>,
    /// The same state with no keyboard words: what a window shows.
    pub line_ui: String,
    pub second_line_ui: Option<String>,
    /// UTC seconds.
    pub expires_at: u64,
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
    /// Device and inode of the file (a file index on Windows), where the
    /// platform has them; null otherwise, and then they are not compared.
    pub dev: Option<u64>,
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

// ---------------------------------------------------------------------------
// Version order. The one place a version string is read and ordered: `tunlion
// update` asks it whether a release is newer, and the desktop compares the
// app's bundled CLI with the installed one through the same type. It lives in
// this file because this is the one file the desktop shares with the CLI.
// `cli/src/version_order.rs` re-exports it and holds its tests; a guard
// (`tests/cli_integration/one_version_order.rs`) fails when a second parser
// appears.
//
// Order: `major.minor.patch`, then a release before any pre-release of the
// same number (`0.9.4-beta.2` < `0.9.4`), then the pre-release NUMBER
// (`beta.2` > `beta.1`; found live when `--beta` kept offering beta.1 to
// beta.2). A `+build` suffix never counts.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// major, minor, patch.
    pub core: (u64, u64, u64),
    /// Release (`true`) sorts after every pre-release of its number.
    release: bool,
    /// The trailing number of the pre-release tag (`beta.2` is 2), 0 when none.
    pre_num: u64,
}

impl Version {
    /// A strict read: exactly `major.minor.patch`, an optional leading `v`, an
    /// optional `-pre` and an optional `+build`. `None` for anything else.
    pub fn parse(s: &str) -> Option<Version> {
        let s = s.trim().trim_start_matches('v');
        let s = s.split_once('+').map_or(s, |(v, _)| v);
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) if !p.is_empty() => (c, Some(p)),
            Some(_) => return None,
            None => (s, None),
        };
        let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
        let core = (it.next()??, it.next()??, it.next()??);
        if it.next().is_some() {
            return None;
        }
        Some(Version { core, release: pre.is_none(), pre_num: pre_number(pre) })
    }

    /// A tag from a release list: what is not a version reads as `0.0.0`, so a
    /// stray tag is never "newer" than a real one.
    pub fn lenient(s: &str) -> Version {
        Version::parse(s).unwrap_or(Version { core: (0, 0, 0), release: false, pre_num: 0 })
    }

    pub fn is_pre(&self) -> bool {
        !self.release
    }

    /// `0.9.4`, or `0.9.4-pre`, for logs.
    pub fn short(&self) -> String {
        let (a, b, c) = self.core;
        format!("{a}.{b}.{c}{}", if self.is_pre() { "-pre" } else { "" })
    }
}

fn pre_number(pre: Option<&str>) -> u64 {
    pre.and_then(|p| p.rsplit('.').next()).and_then(|n| n.parse().ok()).unwrap_or(0)
}

// --------------------------------------------------- routes and exit nodes --
//
// What every client offers for subnet routes and exit nodes, from what the
// CLI's JSON says (`devices --json` rows' `networks` and `forwards`, and
// `l3.exits` of `status --json`): the CLI's `grant` pick list and `set`
// menu, and the window's device page and Settings, render these and decide
// nothing of their own.

/// The route a "Use <router> as exit node" choice grants.
pub const EXIT_ROUTE: &str = "0.0.0.0/0";

/// One way to use a device as a router: a network it is on, or its exit
/// node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteOffer {
    pub cidr: String,
    pub iface: String,
    pub exit: bool,
}

/// What a device offers as a router, from what it says about itself
/// (`networks` as (prefix, interface, exit), `forwards`): nothing unless it
/// can forward; then each network it is on, each once (an exit prefix is no
/// network: its `exit` is the core's rule, carried in the JSON), then its
/// exit node. Pure.
pub fn route_offers(networks: &[(String, String, bool)], forwards: bool) -> Vec<RouteOffer> {
    if !forwards {
        return Vec::new();
    }
    let mut out: Vec<RouteOffer> = Vec::new();
    for (cidr, iface, exit) in networks {
        let cidr = cidr.trim();
        if !cidr.is_empty() && !exit && !out.iter().any(|o| o.cidr == cidr) {
            out.push(RouteOffer { cidr: cidr.to_string(), iface: iface.trim().to_string(), exit: false });
        }
    }
    out.push(RouteOffer { cidr: EXIT_ROUTE.to_string(), iface: String::new(), exit: true });
    out
}

/// An offer in words: "Use studio's network 192.168.1.0/24 (eth0)", "Use
/// studio as exit node". Pure.
pub fn route_offer_words(router: &str, o: &RouteOffer) -> String {
    match (o.exit, o.iface.is_empty()) {
        (true, _) => format!("Use {router} as exit node"),
        (false, true) => format!("Use {router}'s network {}", o.cidr),
        (false, false) => format!("Use {router}'s network {} ({})", o.cidr, o.iface),
    }
}

/// Why an exit node granted to this device cannot carry its traffic, in the
/// words every client shows (the desktop's Settings line, `status`): `why`
/// is the router's own reason code from `status --json`'s
/// `l3.exits.unusable` (`mesh::route::ForwardBlock::code`, or
/// `not-serving`). Pure.
pub fn exit_unusable_words(router: &str, why: &str) -> String {
    // This device's own reason (`ForwardBlock::here_code`: "here-" and the
    // block's code), not the router's.
    if let Some(code) = why.strip_prefix("here-") {
        let reason = match code {
            "userspace" => "this device runs without the kernel overlay",
            _ => "this device cannot route through an exit node",
        };
        return format!("Granted, but this device cannot use {router}: {reason}.");
    }
    let reason = match why {
        "userspace" => "it runs without the kernel overlay",
        "platform" => "only Linux devices can be exit nodes",
        _ => "it has not taken the grant up yet",
    };
    format!("Granted, but {router} cannot carry it: {reason}.")
}

/// The name an exit value (`l3.exits.allowed` / `inUse`, what `set
/// exit-node` stores) is shown by: the daemon's `l3.exits.labels` entry for
/// it (THE naming rule, `device_name::router_names`), else the value itself.
/// Every client shows exits through this. Pure.
pub fn exit_label(labels: &[(String, String)], value: &str) -> String {
    labels.iter().find(|(v, _)| v == value).map(|(_, l)| l.clone()).unwrap_or_else(|| value.to_string())
}

/// The exit node picker: (value `set exit-node` stores, label) per row, and
/// the row the setting points at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitChoices {
    pub rows: Vec<(String, String)>,
    pub picked: usize,
}

/// The exit node picker every client shows: None, then each router whose
/// exit route this device holds (`allowed`), the one in use marked, then a
/// router the setting names that is not granted now. The setting
/// (`granted`, the default, or empty: the one in use; `none`; a router)
/// points at its row. Pure.
pub fn exit_choices(allowed: &[String], in_use: Option<&str>, setting: &str, labels: &[(String, String)]) -> ExitChoices {
    let mut routers: Vec<&str> = Vec::new();
    for a in allowed.iter().map(|a| a.trim()) {
        if !a.is_empty() && !a.eq_ignore_ascii_case("none") && !a.eq_ignore_ascii_case("granted") && !routers.contains(&a) {
            routers.push(a);
        }
    }
    let in_use = in_use.filter(|u| routers.contains(u));
    let mut rows = vec![("none".to_string(), "None".to_string())];
    rows.extend(routers.iter().map(|r| {
        let name = exit_label(labels, r);
        (r.to_string(), if in_use == Some(*r) { format!("{name} (in use)") } else { name })
    }));
    let named = setting.trim();
    let unset = named.is_empty() || named.eq_ignore_ascii_case("granted");
    if !unset && !named.eq_ignore_ascii_case("none") && !routers.contains(&named) {
        rows.push((named.to_string(), format!("{named} (not granted now)")));
    }
    let at = |v: &str| rows.iter().position(|(x, _)| x == v);
    let picked = if named.eq_ignore_ascii_case("none") {
        0
    } else if unset {
        in_use.and_then(at).unwrap_or(0)
    } else {
        at(named).unwrap_or(0)
    };
    ExitChoices { rows, picked }
}
