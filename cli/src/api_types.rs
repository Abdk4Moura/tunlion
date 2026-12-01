//! Wire types of tunlion's local API.
//!
//! SELF-CONTAINED: this file uses `serde` and `std` only, and nothing else
//! from the CLI (no `crate::`, no `super::`). A desktop crate includes it by
//! path, `#[path = "../../cli/src/api_types.rs"] mod api_types;`, so it must
//! compile on its own. `api_types_tests::the_file_stays_self_contained`
//! enforces that; its golden tests live there too, outside this file.
//!
//! `tunlion dashboard` serves this API on 127.0.0.1 to the dashboard page, and
//! a desktop shell (or the tray page inside it) speaks the same one. Every
//! request and reply body is one of these types, so the two ends cannot drift
//! apart silently: a change here is a change to the wire, and the golden
//! tests say exactly which bytes it changes.
//!
//! Field order is alphabetical in every struct. Before these types existed the
//! replies were built with `serde_json::json!`, whose maps sort their keys, so
//! alphabetical order keeps the bytes the page already reads.
//!
//! Rows the CLI owns elsewhere (device rows, permission rows, the ladder, open
//! invitations) stay type parameters here, and the CLI fills them with its own
//! values.
#![allow(dead_code)]

use serde::{Deserialize, Serialize};

/// The version of this API. Bumped when a reply loses or changes a field, or a
/// request needs a new one; adding an optional field does not bump it. It is
/// sent in `/api/state` and in the `dashboard --json` line, so a shell can
/// refuse a dashboard it does not understand instead of misreading it.
pub const API_VERSION: u32 = 1;

// ---------------------------------------------------------------------------
// Errors and plain outcomes

/// A refused or malformed request: `{"error": ..., "ok": false}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorReply {
    pub error: String,
    pub ok: bool,
}

impl ErrorReply {
    pub fn new(error: impl Into<String>) -> Self {
        ErrorReply { error: error.into(), ok: false }
    }
}

/// `{"ok": true}`, the reply to a session trade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OkReply {
    pub ok: bool,
}

/// A step that could not start, said in words: `{"message": ..., "ok": false}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageReply {
    pub message: String,
    pub ok: bool,
}

impl MessageReply {
    pub fn failed(message: impl Into<String>) -> Self {
        MessageReply { message: message.into(), ok: false }
    }
}

/// What a CLI command run on the page's behalf did: its exit code and what it
/// printed, cleaned of colour. `ok` is `exit == 0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandReply {
    pub exit: i32,
    pub message: String,
    pub ok: bool,
}

impl CommandReply {
    pub fn new(exit: i32, message: impl Into<String>) -> Self {
        CommandReply { exit, message: message.into(), ok: exit == 0 }
    }
}

// ---------------------------------------------------------------------------
// POST /api/session

/// The one-time secret from the link's fragment, traded once for a cookie.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SessionRequest {
    #[serde(default)]
    pub secret: String,
}

// ---------------------------------------------------------------------------
// GET /api/state

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Me {
    pub identity: bool,
    pub name: String,
    pub owner: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonState {
    /// The control socket answered, so asks and online state are real.
    pub answering: bool,
    /// A daemon process is alive (its pid file names a live process).
    pub running: bool,
}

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
/// Every surface uses it: `requests approve` with no `--for`, the dashboard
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

/// The shape of a `--for` length a page may send: 1 to 5 digits with no
/// leading zero, then m, h, d or w. Pure.
pub fn valid_duration(d: &str) -> bool {
    let (num, unit) = d.split_at(d.len().saturating_sub(1));
    !num.is_empty()
        && num.len() <= 5
        && !num.starts_with('0')
        && num.bytes().all(|b| b.is_ascii_digit())
        && matches!(unit, "m" | "h" | "d" | "w")
}

/// A length the dashboard's approve takes: [`valid_duration`], at most a
/// year (the longest an ask may carry). Pure.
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

/// Everything the dashboard shows, read from this machine. `D`, `P`, `L` and
/// `I` are the CLI's device, permission, ladder and invitation rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State<D, P, L, I> {
    pub api_version: u32,
    pub daemon: DaemonState,
    pub devices: Vec<D>,
    pub history: Vec<String>,
    pub invitations: Vec<I>,
    pub ladder: Vec<L>,
    pub me: Me,
    pub now: u64,
    pub ok: bool,
    pub perms: Vec<P>,
    pub requests: Vec<Ask>,
}

// ---------------------------------------------------------------------------
// POST /api/act

/// One action. Which fields matter depends on `verb`; the server checks each
/// against a closed set before anything runs. Unknown fields are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ActRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap: Option<String>,
    /// The page's second, explicit click for an approval with NO END
    /// (`for: "never"`); an approve for never without it is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// How long an approval lasts, such as `1d` (approve), or when a
    /// device's access ends (extend: a duration such as `7d`, or `never`).
    #[serde(default, rename = "for", skip_serializing_if = "Option::is_none")]
    pub for_: Option<String>,
    /// A request id (approve, deny).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    /// An invitation id (withdraw).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
    /// A ladder rung (promote, demote).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default)]
    pub verb: String,
}

// The reply is a CommandReply, or an ErrorReply when the request is refused.

// ---------------------------------------------------------------------------
// POST /api/invite

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InviteRequest {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub expires: String,
    /// `person`, `device` or `runner`.
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub name: String,
}

/// The invitation text, shown once. A failure is a CommandReply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteReply {
    pub invitation: String,
    pub message: String,
    pub ok: bool,
}

// ---------------------------------------------------------------------------
// /api/code: a spoken pairing code

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CodeRequest {
    /// `person` or `device`.
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub name: String,
}

/// A QR code as a row-major string of `0` and `1`, `width` cells a side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Qr {
    pub cells: String,
    pub width: usize,
}

/// POST /api/code, when the code was made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeStarted {
    pub code: String,
    pub name: String,
    pub ok: bool,
    pub qr: Option<Qr>,
}

/// How a code ended: claimed (`ok`), failed, or cancelled (exit 130).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeDone {
    pub exit: i32,
    pub message: String,
    pub ok: bool,
}

/// GET /api/code and POST /api/code/cancel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CodeStatus {
    /// A code was made in this dashboard: open (`active`) or ended (`done`).
    Job {
        active: bool,
        code: Option<String>,
        done: Option<CodeDone>,
        kind: String,
        name: String,
        ok: bool,
        qr: Option<Qr>,
    },
    /// No code was made yet.
    Idle { active: bool, ok: bool },
}

// ---------------------------------------------------------------------------
// `tunlion dashboard --json`

/// The one line `tunlion dashboard --json` prints on stdout once it listens.
/// `url` carries the one-time secret in its fragment (`#k=<64 hex>`): open it
/// once, as is. Nothing else is printed on stdout in that mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardLine {
    pub api_version: u32,
    pub port: u16,
    pub url: String,
}

// ---------------------------------------------------------------------------
// `tunlion requests --json`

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

// ---------------------------------------------------------------------------
// Opening a sign-in link in a browser

/// The page a sign-in link is handed to a browser in. The link never goes on
/// a command line: the opener writes this page to an owner-only file (0600 in
/// a 0700 directory; an owner-only ACL on Windows), opens the FILE, and the
/// page sends the browser on to `url` (a meta refresh, and a script that
/// follows the page's one link, which carries `url` HTML-escaped: WebKit
/// sometimes skips a zero-delay refresh on a file:// page). `tunlion
/// dashboard` does this, and a
/// desktop shell opening the dashboard in a browser does the same. Delete the
/// file once the link is used or expires.
pub fn redirect_page(url: &str) -> String {
    let mut u = String::with_capacity(url.len());
    for c in url.chars() {
        match c {
            '&' => u.push_str("&amp;"),
            '<' => u.push_str("&lt;"),
            '>' => u.push_str("&gt;"),
            '"' => u.push_str("&quot;"),
            '\'' => u.push_str("&#39;"),
            c => u.push(c),
        }
    }
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"referrer\" content=\"no-referrer\">\
         <meta http-equiv=\"refresh\" content=\"0;url={u}\"><title>tunlion</title></head>\
         <body><p><a href=\"{u}\">Open the tunlion dashboard</a></p>\
         <script>location.replace(document.links[0].href)</script></body></html>\n"
    )
}
