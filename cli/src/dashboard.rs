//! `tunlion dashboard`: one screen for this device's relationships.
//!
//! The dashboard is a convenience screen served BY this device, never a control
//! plane. Everything it changes is a local write on this machine, made under its
//! owner's click: the same verbs the CLI runs (`grant`, `revoke`, `devices
//! revoke|restore|forget`, `requests approve|deny`, `add --out`), so the gates
//! that guard those verbs guard the dashboard too.
//!
//! Who can reach it:
//! - It listens on 127.0.0.1 only, on a random port.
//! - The browser is opened with a one-time secret in the URL fragment (never
//!   sent to a server, never in a Referer). The page trades it once for a
//!   session cookie (HttpOnly, SameSite=Strict). A second use is refused.
//! - Every request must name this listener in Host (a DNS-rebinding page names
//!   its own host) and, when the browser sends one, in Origin. Writes require
//!   Origin.
//! - How a browser gets the link (`open_plan`):
//!   - macOS and Windows: the link is written into an owner-only redirect
//!     page (0600 in a 0700 per-user directory; an owner-only ACL on
//!     Windows) and the browser is given the page's path, so the link is on
//!     no command line. The page is deleted when the link is used, when it
//!     expires, or when the dashboard closes.
//!   - Linux: the URL is opened directly. Every connection is checked for
//!     the user it comes from (below), and confined browsers (snap, flatpak)
//!     cannot read a page in a hidden or runtime directory. If that check
//!     does not work on this machine (probed at start), nothing is opened
//!     and the link is printed for the person to copy.
//! - The link expires: 30 seconds after it is handed out when it is opened
//!   in a browser or printed for `--json`; 10 minutes when it is printed for
//!   a person to copy.
//! - Another local user:
//!   - Linux: a connection from a different user is refused outright,
//!     whatever it carries (`/proc/net/tcp` names the peer socket's owner).
//!   - macOS: no per-connection owner table exists, and `getpeereid` /
//!     `LOCAL_PEERCRED` work on unix-domain sockets only. The sign-in (the
//!     one request that trades the secret for a session) is refused unless
//!     `lsof` finds the client end among this user's own sockets
//!     (`platform::fs_at::loopback_peer_is_this_user`).
//!   - Windows: the sign-in is refused unless the process owning the client
//!     end (GetExtendedTcpTable) runs as this user (its token's user SID,
//!     compared with ours). Same function.
//! - It closes when the background service it started beside stops.
//!
//! Actions run this same binary with a fixed argument vector (no shell): every
//! argument is checked against a closed set first (a device must be one this
//! machine stores, a capability and a duration must match their shapes), so a
//! request cannot smuggle a flag in.

use anyhow::Result;
use serde_json::Value;
use crate::api_types as api;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const INDEX_HTML: &[u8] = include_bytes!("../dashboard-dist/dashboard.html");
const DASHBOARD_JS: &[u8] = include_bytes!("../dashboard-dist/dashboard.js");
const DASHBOARD_CSS: &[u8] = include_bytes!("../dashboard-dist/dashboard.css");

/// The cookie that carries a session after the secret was traded.
const COOKIE: &str = "tl_dash";
/// Wrong secrets tolerated before the listener stops accepting any.
const MAX_BAD_SECRETS: u32 = 5;
const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024;

/// The signaling server this dashboard was started with. Its child commands
/// must use the same one: a code minted on another server cannot be claimed.
static SERVER: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn self_command() -> std::io::Result<tokio::process::Command> {
    let mut c = crate::platform::tokio_command(std::env::current_exe()?);
    if let Some(s) = SERVER.get() {
        c.env("TUNLION_SERVER", s);
    }
    c.env("TUNLION_NONINTERACTIVE", "1").env("TUNLION_COLOR", "never").env("NO_COLOR", "1");
    Ok(c)
}

/// What a request looks like to the gate: no sockets, so the rules are tested
/// directly.
#[derive(Debug, Default, Clone)]
pub(crate) struct Req {
    pub method: String,
    pub path: String,
    /// Header names lowercased.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    fn cookie(&self, name: &str) -> Option<String> {
        let raw = self.header("cookie")?;
        raw.split(';').find_map(|kv| {
            let (k, v) = kv.trim().split_once('=')?;
            (k == name).then(|| v.to_string())
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Host names something other than this listener (DNS rebinding).
    BadHost,
    /// Origin names another site, or a write came without one.
    BadOrigin,
    /// No valid session.
    NoSession,
    /// The secret was wrong, already used, or too many were wrong.
    BadSecret(&'static str),
}

impl Refusal {
    fn status(&self) -> (u16, &'static str) {
        match self {
            Refusal::BadHost | Refusal::BadOrigin => (403, "Forbidden"),
            Refusal::NoSession | Refusal::BadSecret(_) => (401, "Unauthorized"),
        }
    }
    fn message(&self) -> &'static str {
        match self {
            Refusal::BadHost => "This dashboard only answers at its own address.",
            Refusal::BadOrigin => "Requests from other sites are refused.",
            Refusal::NoSession => "Not signed in. Run `tunlion dashboard` again to open a new link.",
            Refusal::BadSecret(m) => m,
        }
    }
}

/// The listener's secret and sessions.
pub(crate) struct Gate {
    port: u16,
    secret: String,
    secret_used: bool,
    bad_secrets: u32,
    sessions: Vec<String>,
    /// When the link was handed out, and how long it may be redeemed after.
    issued: std::time::Instant,
    ttl: Duration,
    /// The owner-only page that handed the link to a browser, deleted once
    /// the link is used or expires.
    link_file: Option<std::path::PathBuf>,
}

/// How long a link may wait to be opened when it is opened in a browser or
/// handed to a program with `--json`: both use it at once.
pub(crate) const LINK_TTL_OPENED: Duration = Duration::from_secs(30);
/// How long a link may wait when a person copies it from the terminal
/// (`--no-open`, or no browser could be opened).
pub(crate) const LINK_TTL_TYPED: Duration = Duration::from_secs(10 * 60);

impl Gate {
    pub(crate) fn new(port: u16, secret: String) -> Self {
        Gate {
            port,
            secret,
            secret_used: false,
            bad_secrets: 0,
            sessions: Vec::new(),
            issued: std::time::Instant::now(),
            ttl: LINK_TTL_TYPED,
            link_file: None,
        }
    }

    /// The link was handed out now and is good for `ttl`.
    pub(crate) fn start_clock(&mut self, ttl: Duration) {
        self.issued = std::time::Instant::now();
        self.ttl = ttl;
    }

    /// The page the link was handed to the browser in; deleted with the link.
    pub(crate) fn set_link_file(&mut self, path: std::path::PathBuf) {
        self.link_file = Some(path);
    }

    /// Delete the link page now (the link was used, expired, or the
    /// dashboard is closing).
    pub(crate) fn drop_link_file(&mut self) {
        if let Some(p) = self.link_file.take() {
            let _ = std::fs::remove_file(p);
        }
    }

    /// Delete the link page if the link's time is up at `now`.
    pub(crate) fn expire_link_file(&mut self, now: std::time::Instant) {
        if now.saturating_duration_since(self.issued) >= self.ttl {
            self.drop_link_file();
        }
    }

    fn origins(&self) -> [String; 2] {
        [format!("http://127.0.0.1:{}", self.port), format!("http://localhost:{}", self.port)]
    }

    /// Host and Origin. Every request, static or API.
    pub(crate) fn check_site(&self, req: &Req) -> Result<(), Refusal> {
        let host = req.header("host").unwrap_or("");
        if host != format!("127.0.0.1:{}", self.port) && host != format!("localhost:{}", self.port) {
            return Err(Refusal::BadHost);
        }
        let ours = self.origins();
        match req.header("origin") {
            Some(o) if ours.iter().any(|x| x == o) => {}
            Some(_) => return Err(Refusal::BadOrigin),
            // A same-origin GET carries no Origin; a write always does.
            None if req.method != "GET" => return Err(Refusal::BadOrigin),
            None => {}
        }
        // Fetch metadata, when the browser sends it, must say same-origin for
        // the API (a navigation to a page is `none` or `same-origin`).
        if req.path.starts_with("/api/") {
            if let Some(site) = req.header("sec-fetch-site") {
                if site != "same-origin" {
                    return Err(Refusal::BadOrigin);
                }
            }
        }
        Ok(())
    }

    /// Trade the one-time secret for a session token.
    pub(crate) fn redeem(&mut self, offered: &str, token: String) -> Result<String, Refusal> {
        self.redeem_at(offered, token, std::time::Instant::now())
    }

    pub(crate) fn redeem_at(&mut self, offered: &str, token: String, now: std::time::Instant) -> Result<String, Refusal> {
        if self.bad_secrets >= MAX_BAD_SECRETS {
            return Err(Refusal::BadSecret("Too many wrong links. Run `tunlion dashboard` again."));
        }
        if self.secret_used {
            return Err(Refusal::BadSecret("This link was already used. Run `tunlion dashboard` again for a new one."));
        }
        if now.saturating_duration_since(self.issued) > self.ttl {
            self.drop_link_file();
            return Err(Refusal::BadSecret("This link expired before it was opened. Run `tunlion dashboard` again for a new one."));
        }
        if !ct_eq(offered.as_bytes(), self.secret.as_bytes()) {
            self.bad_secrets += 1;
            return Err(Refusal::BadSecret("That link is not this dashboard's. Run `tunlion dashboard` again."));
        }
        self.secret_used = true;
        self.drop_link_file();
        self.sessions.push(token.clone());
        Ok(token)
    }

    pub(crate) fn has_session(&self, req: &Req) -> bool {
        match req.cookie(COOKIE) {
            Some(t) => self.sessions.iter().any(|s| ct_eq(s.as_bytes(), t.as_bytes())),
            None => false,
        }
    }
}

/// Constant-time equality for secrets of the same length.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("system randomness");
    hex::encode(b)
}

// ---------------------------------------------------------------------------
// Input shapes. Anything that reaches an argument vector passes one of these.

fn valid_cap(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= 64
        && c.as_bytes()[0].is_ascii_lowercase()
        && c.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b":/._-".contains(&b))
}

/// The shape of a length the page may send (shared with the tray's check).
fn valid_duration(d: &str) -> bool {
    api::valid_duration(d)
}

fn valid_new_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 32
        && n.as_bytes()[0].is_ascii_alphanumeric()
        && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

/// A device name the request names must be one this machine stores, exactly.
fn known_device(name: &str) -> bool {
    !name.starts_with('-') && crate::devices_store::devices_load().iter().any(|(n, _)| n == name)
}

/// The argument vector for an action, or why it is refused. Pure, so the
/// whitelist is tested without running anything.
pub(crate) fn action_argv(a: &api::ActRequest, is_known: &dyn Fn(&str) -> bool) -> Result<Vec<String>, String> {
    let verb = a.verb.as_str();
    let opt = |v: &Option<String>| v.clone().unwrap_or_default();
    let device = || -> Result<String, String> {
        let d = opt(&a.device);
        if is_known(&d) { Ok(d) } else { Err(format!("No device named '{d}' here.")) }
    };
    let cap = || -> Result<String, String> {
        let c = opt(&a.cap);
        if valid_cap(&c) { Ok(c) } else { Err("That is not a capability name.".to_string()) }
    };
    let id = || -> Result<String, String> {
        a.id.map(|n| n.to_string()).ok_or_else(|| "A request id is a number.".to_string())
    };
    let v = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    Ok(match verb {
        "grant" => { let (d, c) = (device()?, cap()?); [v(&["grant"]), vec![d, c], v(&["-y"])].concat() }
        "revoke-cap" => { let (d, c) = (device()?, cap()?); [v(&["revoke"]), vec![d, c], v(&["-y"])].concat() }
        "cut" => [v(&["demote"]), vec![device()?], v(&["--to", "cut", "-y"])].concat(),
        "restore" => [v(&["promote"]), vec![device()?], v(&["-y"])].concat(),
        // The ladder: one step, or `to` a named rung.
        "promote" | "demote" => {
            let d = device()?;
            let to = opt(&a.to);
            let mut argv = [vec![verb.to_string()], vec![d]].concat();
            if !to.is_empty() {
                let Some(r) = crate::ladder::Rung::parse(&to) else {
                    return Err("Pick a rung: cut, paired, device or shell.".to_string());
                };
                argv.extend(v(&["--to", r.word()]));
            }
            argv.push("-y".to_string());
            argv
        }
        "forget" => [v(&["devices", "forget"]), vec![device()?], v(&["-y"])].concat(),
        "approve" => {
            let (i, c, dur) = (id()?, cap()?, opt(&a.for_));
            // `never` is the page's explicit, confirmed "no end": it needs
            // the confirm flag the page's second click sends, and is passed
            // as typed, never defaulted. A length is at most a year, the
            // longest an ask may carry (the same check the page applies).
            if dur == "never" {
                if a.confirm != Some(true) {
                    return Err("No end needs confirming: confirm it on the page.".to_string());
                }
            } else if !api::valid_length(&dur) {
                return Err("Pick how long: for example 1h, 1d or 7d (at most a year), or never.".to_string());
            }
            [v(&["requests", "approve"]), vec![i], v(&["--allow"]), vec![c], v(&["--for"]), vec![dur], v(&["-y"])].concat()
        }
        "deny" => [v(&["requests", "deny"]), vec![id()?], v(&["-y"])].concat(),
        // Set when a device's access here ends ("Extend 7 days", "Ends").
        // `for` is a duration or `never`; the CLI applies an earlier end at
        // once and decides whether a later one needs consent.
        "extend" => {
            let (d, c, dur) = (device()?, cap()?, opt(&a.for_));
            // `never` (no end) only with the page's explicit confirm, as
            // for approve.
            if dur == "never" {
                if a.confirm != Some(true) {
                    return Err("No end needs confirming: confirm it on the page.".to_string());
                }
            } else if !valid_duration(&dur) {
                return Err("Pick when it ends: for example 1d or 7d, or never.".to_string());
            }
            [v(&["grant"]), vec![d, c], v(&["--for"]), vec![dur], v(&["-y"])].concat()
        }
        // An invitation is named by its listed id (12 hex digits), never by a
        // free-form string, so nothing the page sends can become a flag. The
        // CLI then refuses an id that is not outstanding.
        "withdraw" => {
            let inv = opt(&a.invite);
            if inv.len() != 12 || !inv.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return Err("That is not an invitation id.".to_string());
            }
            [v(&["add", "--withdraw"]), vec![inv], v(&["-y"])].concat()
        }
        other => return Err(format!("Unknown action '{other}'.")),
    })
}

/// `add --out` for an invitation. Returns the argv and the file it writes.
pub(crate) fn invite_argv(a: &api::InviteRequest, out: &std::path::Path) -> Result<Vec<String>, String> {
    let kind = a.kind.clone();
    if !matches!(kind.as_str(), "person" | "device" | "runner") {
        return Err("Pick who it is for: a person, one of your devices, or a machine.".to_string());
    }
    let name = a.name.clone();
    if !valid_new_name(&name) {
        return Err("Give it a short name: letters, digits, dot, dash.".to_string());
    }
    let expires = a.expires.clone();
    if !valid_duration(&expires) {
        return Err("Pick when it ends: for example 1d or 7d.".to_string());
    }
    let caps: Vec<String> = a.allow.clone();
    if caps.iter().any(|c| !valid_cap(c)) {
        return Err("One of the capabilities is not a capability name.".to_string());
    }
    let mut argv = vec!["add".to_string(), "--for".into(), kind.clone(), "--name".into(), name];
    if !caps.is_empty() && kind != "runner" {
        argv.push("--allow".into());
        argv.push(caps.join(","));
    }
    argv.extend(["--expires".to_string(), expires, "--out".into(), out.display().to_string(), "-y".into()]);
    Ok(argv)
}

/// Run this binary with `argv`, no shell, no terminal. (exit code, what it said)
async fn run_self(argv: &[String]) -> (i32, String) {
    let mut cmd = match self_command() {
        Ok(c) => c,
        Err(e) => return (1, format!("cannot find this program on disk: {e}")),
    };
    let child = cmd
        .args(argv)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(Duration::from_secs(60), child).await {
        Ok(Ok(out)) => {
            let mut said = String::from_utf8_lossy(&out.stderr).to_string();
            said.push_str(&String::from_utf8_lossy(&out.stdout));
            (out.status.code().unwrap_or(1), clean_text(&said))
        }
        Ok(Err(e)) => (1, format!("could not start the command: {e}")),
        Err(_) => (1, "the command did not finish within 60 seconds".to_string()),
    }
}

/// Strip ANSI escapes and blank lines; keep it short.
fn clean_text(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for d in chars.by_ref() {
                    if d.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    let lines: Vec<&str> = out.lines().map(str::trim_end).filter(|l| !l.trim().is_empty()).collect();
    lines.iter().take(24).cloned().collect::<Vec<_>>().join("\n")
}

// ---------------------------------------------------------------------------
// State the page shows. All read from this machine.

fn daemon_log_tail(max_lines: usize) -> Vec<String> {
    let path = crate::platform::Paths::config_path("daemon.log");
    let Ok(raw) = std::fs::read(&path) else { return Vec::new() };
    let start = raw.len().saturating_sub(96 * 1024);
    let text = clean_text_keep_all(&String::from_utf8_lossy(&raw[start..]));
    let mut lines: Vec<String> = text.lines().map(str::to_string).filter(|l| !l.trim().is_empty()).collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0); // a partial first line
    }
    let n = lines.len();
    lines.split_off(n.saturating_sub(max_lines))
}

fn clean_text_keep_all(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for d in chars.by_ref() {
                    if d.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

async fn state_json() -> api::State<Value, Value, Value, Value> {
    let now = crate::capability::now_secs();
    let all = crate::devices_store::devices_load();
    let devices = crate::dispatch::devices_json_rows(&all).await;
    let perms: Vec<Value> = crate::device_perms::all_device_perms(now).iter().map(crate::device_perms::to_json).collect();
    let pending = crate::ctl::try_list_pending().await;
    let requests: Vec<api::Ask> = pending
        .as_ref()
        .map(|v| {
            crate::request_entries(v, false)
                .into_iter()
                .map(|r| api::Ask::new(r.ago, r.capability, r.id, r.peer, r.wants.map(crate::ask_window::wire_word)))
                .collect()
        })
        .unwrap_or_default();
    api::State {
        api_version: api::API_VERSION,
        daemon: api::DaemonState { answering: pending.is_some(), running: crate::shell_support::daemon_alive().is_some() },
        devices,
        history: daemon_log_tail(300),
        invitations: crate::armed::outstanding().iter().map(|o| o.to_json()).collect(),
        ladder: crate::ladder::dashboard_ladder(),
        me: api::Me {
            identity: crate::identity_flow::has_identity(),
            name: crate::display_name(),
            owner: crate::load_owner_key().is_some(),
        },
        now,
        ok: true,
        perms,
        requests,
    }
}


// ---------------------------------------------------------------------------
// A spoken pairing code: `add --word <words>` run as a child that waits for the
// other side to claim it. One at a time; the page polls it.

#[derive(Default)]
pub(crate) struct CodeJob {
    name: String,
    kind: String,
    code: Option<String>,
    done: Option<(i32, String)>,
    cancel: Option<Arc<tokio::sync::Notify>>,
}

pub(crate) type Codes = Arc<Mutex<Option<CodeJob>>>;

/// argv for a pairing code (`person` pairs only; `device` enrols into your
/// devices and needs the owner key, as `add --for device` does).
pub(crate) fn code_argv(a: &api::CodeRequest, words: &str) -> Result<Vec<String>, String> {
    let kind = a.kind.clone();
    if !matches!(kind.as_str(), "person" | "device") {
        return Err("Pick who it is for: a person or one of your devices.".to_string());
    }
    let name = a.name.clone();
    if !valid_new_name(&name) {
        return Err("Give it a short name: letters, digits, dot, dash.".to_string());
    }
    Ok(vec!["add".into(), "--for".into(), kind, "--name".into(), name, "--word".into(), words.to_string()])
}

fn qr_cells(text: &str) -> Option<api::Qr> {
    let c = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M).ok()?;
    let w = c.width();
    let cells: String = (0..w * w).map(|i| if c[(i % w, i / w)] == qrcode::Color::Dark { '1' } else { '0' }).collect();
    Some(api::Qr { cells, width: w })
}

async fn start_code(codes: &Codes, a: &api::CodeRequest) -> Resp {
    {
        let g = codes.lock().unwrap();
        if let Some(j) = g.as_ref() {
            if j.done.is_none() {
                return Resp::typed(400, &api::ErrorReply::new(format!("A code for {} is still open. Cancel it first.", j.name)));
            }
        }
    }
    let words = filament_pair::words::mint_words();
    let argv = match code_argv(a, &words) {
        Ok(v) => v,
        Err(msg) => return Resp::typed(400, &api::ErrorReply::new(msg)),
    };
    let mut cmd = match self_command() {
        Ok(c) => c,
        Err(e) => return Resp::typed(200, &api::MessageReply::failed(format!("cannot find this program on disk: {e}"))),
    };
    let log = crate::settings::config_dir().join(format!("dashboard-code-{}.log", random_hex(6)));
    let Ok(out) = std::fs::File::create(&log) else {
        return Resp::typed(200, &api::MessageReply::failed("could not write in the config dir"));
    };
    let err = match out.try_clone() { Ok(f) => f, Err(_) => return Resp::typed(200, &api::MessageReply::failed("could not write in the config dir")) };
    let child = cmd
        .args(&argv)
        .stdin(std::process::Stdio::null())
        .stdout(out)
        .stderr(err)
        .kill_on_drop(true)
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return Resp::typed(200, &api::MessageReply::failed(format!("could not start the command: {e}"))),
    };
    let name = argv[4].clone();
    let kind = argv[2].clone();
    let cancel = Arc::new(tokio::sync::Notify::new());
    *codes.lock().unwrap() = Some(CodeJob { name: name.clone(), kind, code: None, done: None, cancel: Some(cancel.clone()) });
    // The full code is the words plus a number the ceremony picks: read it
    // from what `add` prints.
    let mut code = None;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        if let Some(i) = text.find(&format!("{words}-")) {
            let rest: String = text[i + words.len() + 1..].chars().take_while(|c| c.is_ascii_digit()).collect();
            if rest.len() >= 3 {
                code = Some(format!("{words}-{rest}"));
                break;
            }
        }
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
    }
    let codes2 = codes.clone();
    if let Some(c) = &code {
        if let Some(j) = codes.lock().unwrap().as_mut() {
            j.code = Some(c.clone());
        }
    }
    tokio::spawn(async move {
        let rc = tokio::select! {
            status = tokio::time::timeout(Duration::from_secs(11 * 60), child.wait()) => match status {
                Ok(Ok(s)) => s.code().unwrap_or(1),
                _ => {
                    let _ = child.kill().await;
                    1
                }
            },
            _ = cancel.notified() => {
                let _ = child.kill().await;
                130
            }
        };
        let said = clean_text(&std::fs::read_to_string(&log).unwrap_or_default());
        let _ = std::fs::remove_file(&log);
        if let Some(j) = codes2.lock().unwrap().as_mut() {
            if j.done.is_none() {
                j.done = Some((rc, said));
            }
        }
    });
    match code {
        Some(c) => {
            let qr = qr_cells(&c);
            Resp::typed(200, &api::CodeStarted { code: c, name, ok: true, qr })
        }
        None => Resp::typed(200, &api::MessageReply::failed("no code was shown")),
    }
}

fn code_status(codes: &Codes) -> api::CodeStatus {
    match codes.lock().unwrap().as_ref() {
        None => api::CodeStatus::Idle { active: false, ok: true },
        Some(j) => api::CodeStatus::Job {
            active: j.done.is_none(),
            code: j.code.clone(),
            done: j.done.as_ref().map(|(rc, said)| api::CodeDone { exit: *rc, message: said.clone(), ok: *rc == 0 }),
            kind: j.kind.clone(),
            name: j.name.clone(),
            ok: true,
            qr: j.code.as_deref().and_then(qr_cells),
        },
    }
}

fn cancel_code(codes: &Codes) {
    let mut g = codes.lock().unwrap();
    if let Some(j) = g.as_mut() {
        if j.done.is_none() {
            if let Some(c) = &j.cancel {
                c.notify_one();
            }
            j.done = Some((130, "Cancelled. The code no longer works.".to_string()));
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP: one request per connection, small and bounded.

struct Resp {
    status: u16,
    reason: &'static str,
    ctype: &'static str,
    body: Vec<u8>,
    extra: Vec<(String, String)>,
}

impl Resp {
    fn json(status: u16, v: Value) -> Self {
        let reason = match status { 200 => "OK", 400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found", _ => "Error" };
        Resp { status, reason, ctype: "application/json", body: v.to_string().into_bytes(), extra: Vec::new() }
    }
    /// A reply body typed in api_types.rs.
    fn typed<T: serde::Serialize>(status: u16, v: &T) -> Self {
        let mut r = Resp::json(status, Value::Null);
        r.body = serde_json::to_vec(v).unwrap_or_else(|_| br#"{"ok":false}"#.to_vec());
        r
    }
    fn refuse(r: Refusal) -> Self {
        let (status, reason) = r.status();
        let mut out = Resp::typed(status, &api::ErrorReply::new(r.message()));
        out.reason = reason;
        out
    }
    fn asset(ctype: &'static str, body: &[u8]) -> Self {
        Resp { status: 200, reason: "OK", ctype, body: body.to_vec(), extra: Vec::new() }
    }
}

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
                   connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

async fn write_resp(stream: &mut TcpStream, r: Resp) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
         X-Frame-Options: DENY\r\nCross-Origin-Opener-Policy: same-origin\r\nCross-Origin-Resource-Policy: same-origin\r\n\
         Content-Security-Policy: {CSP}\r\n",
        r.status, r.reason, r.ctype, r.body.len()
    );
    for (k, v) in &r.extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&r.body).await;
    let _ = stream.flush().await;
}

/// Parse one request. None on anything malformed or too large.
pub(crate) fn parse_request(buf: &[u8]) -> Option<(Req, usize)> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&buf[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let path = first.next()?.to_string();
    let mut headers = Vec::new();
    for l in lines {
        let (k, v) = l.split_once(':')?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    let req = Req { method, path, headers, body: Vec::new() };
    let len: usize = req.header("content-length").map(|v| v.parse().ok()).unwrap_or(Some(0))?;
    if len > MAX_BODY {
        return None;
    }
    Some((req, end + 4 + len))
}

async fn read_request(stream: &mut TcpStream) -> Option<Req> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut chunk)).await.ok()?.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some((mut req, total)) = parse_request(&buf) {
            if buf.len() >= total {
                let start = total - req.header("content-length").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
                req.body = buf[start..total].to_vec();
                return Some(req);
            }
        } else if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            // A complete head that did not parse, or a body over the cap.
            return None;
        }
        if buf.len() > MAX_HEAD + MAX_BODY {
            return None;
        }
    }
}

async fn handle(mut stream: TcpStream, gate: Arc<Mutex<Gate>>, codes: Codes) {
    // Another local user is refused before anything is read.
    if let (Ok(peer), Ok(local)) = (stream.peer_addr(), stream.local_addr()) {
        let me = crate::platform::fs_at::current_uid();
        if let Some(uid) = crate::platform::loopback_peer_uid(peer, local) {
            if uid != me {
                write_resp(&mut stream, Resp::typed(403, &api::ErrorReply::new("This dashboard belongs to another user."))).await;
                return;
            }
        }
    }
    let Some(req) = read_request(&mut stream).await else {
        write_resp(&mut stream, Resp::typed(400, &api::ErrorReply::new("bad request"))).await;
        return;
    };
    // Where the platform cannot name the peer per connection (macOS), the
    // sign-in is checked: it is the request that trades the link's secret
    // for a session, and nothing else answers without one.
    if req.method == "POST" && req.path.split('?').next() == Some("/api/session") {
        if let (Ok(peer), Ok(local)) = (stream.peer_addr(), stream.local_addr()) {
            let ours = tokio::task::spawn_blocking(move || crate::platform::fs_at::loopback_peer_is_this_user(peer, local))
                .await
                .ok()
                .flatten();
            if ours == Some(false) {
                write_resp(&mut stream, Resp::typed(403, &api::ErrorReply::new("This dashboard belongs to another user."))).await;
                return;
            }
        }
    }
    let resp = route(req, &gate, &codes).await;
    write_resp(&mut stream, resp).await;
}

async fn route(req: Req, gate: &Arc<Mutex<Gate>>, codes: &Codes) -> Resp {
    if let Err(r) = gate.lock().unwrap().check_site(&req) {
        return Resp::refuse(r);
    }
    let path = req.path.split('?').next().unwrap_or("").to_string();
    match (req.method.as_str(), path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => Resp::asset("text/html; charset=utf-8", INDEX_HTML),
        ("GET", "/dashboard.js") => Resp::asset("text/javascript; charset=utf-8", DASHBOARD_JS),
        ("GET", "/dashboard.css") => Resp::asset("text/css; charset=utf-8", DASHBOARD_CSS),
        ("POST", "/api/session") => {
            let offered = serde_json::from_slice::<api::SessionRequest>(&req.body).map(|s| s.secret).unwrap_or_default();
            match gate.lock().unwrap().redeem(&offered, random_hex(32)) {
                Ok(token) => {
                    let mut r = Resp::typed(200, &api::OkReply { ok: true });
                    r.extra.push(("Set-Cookie".into(), format!("{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/")));
                    r
                }
                Err(e) => Resp::refuse(e),
            }
        }
        (_, p) if p.starts_with("/api/") => {
            if !gate.lock().unwrap().has_session(&req) {
                return Resp::refuse(Refusal::NoSession);
            }
            api(&req, p, codes).await
        }
        _ => Resp::typed(404, &api::ErrorReply::new("not found")),
    }
}

/// A request body read as its API type. A body that does not fit (a string
/// where a number belongs, say) is refused with the reason, before anything
/// runs. An empty or non-JSON body reads as the type's empty value, as before.
fn body_as<T: serde::de::DeserializeOwned + Default>(req: &Req) -> Result<T, Resp> {
    match serde_json::from_slice::<Value>(&req.body) {
        Err(_) => Ok(T::default()),
        Ok(v) => serde_json::from_value(v)
            .map_err(|e| Resp::typed(400, &api::ErrorReply::new(format!("That request is not shaped right: {e}.")))),
    }
}

async fn api(req: &Req, path: &str, codes: &Codes) -> Resp {
    match (req.method.as_str(), path) {
        ("GET", "/api/state") => Resp::typed(200, &state_json().await),
        ("POST", "/api/act") => {
            let body: api::ActRequest = match body_as(req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            match action_argv(&body, &known_device) {
                Ok(argv) => {
                    let (code, said) = run_self(&argv).await;
                    Resp::typed(200, &api::CommandReply::new(code, said))
                }
                Err(msg) => Resp::typed(400, &api::ErrorReply::new(msg)),
            }
        }
        ("POST", "/api/code") => match body_as::<api::CodeRequest>(req) {
            Ok(b) => start_code(codes, &b).await,
            Err(r) => r,
        },
        ("GET", "/api/code") => Resp::typed(200, &code_status(codes)),
        ("POST", "/api/code/cancel") => {
            cancel_code(codes);
            Resp::typed(200, &code_status(codes))
        }
        ("POST", "/api/invite") => {
            // A fresh owner-only path in the config dir: `add --out` refuses
            // to overwrite, and the file is removed once read.
            let body: api::InviteRequest = match body_as(req) {
                Ok(b) => b,
                Err(r) => return r,
            };
            let out = crate::settings::config_dir().join(format!("dashboard-invite-{}.txt", random_hex(8)));
            match invite_argv(&body, &out) {
                Ok(argv) => {
                    let (code, said) = run_self(&argv).await;
                    let text = std::fs::read_to_string(&out).ok();
                    let _ = std::fs::remove_file(&out);
                    match (code, text) {
                        (0, Some(text)) => Resp::typed(200, &api::InviteReply { invitation: text, message: said, ok: true }),
                        // A zero exit that wrote no file is still a failure.
                        _ => Resp::typed(200, &api::CommandReply { exit: code, message: said, ok: false }),
                    }
                }
                Err(msg) => Resp::typed(400, &api::ErrorReply::new(msg)),
            }
        }
        _ => Resp::typed(404, &api::ErrorReply::new("not found")),
    }
}

/// The one stdout line of `dashboard --json`: what a program that started the
/// dashboard needs to open it. The secret rides only in the URL's fragment.
/// How `tunlion dashboard` hands its link to a browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenPlan {
    /// Open the 127.0.0.1 URL itself. Linux only, where every connection is
    /// checked for the user it comes from, so the link is no use to another
    /// account, and where sandboxed browsers (snap, flatpak) cannot read a
    /// page file in a hidden or runtime directory.
    DirectUrl,
    /// Write an owner-only redirect page and open its path (macOS, Windows).
    LinkFile,
    /// Open nothing; print the link for the person to copy.
    PrintOnly,
}

/// The plan for this OS. On Linux the direct URL is used only when the
/// per-connection user check works here (`uid_check`, probed at start); when
/// it cannot answer (procfs hidden, a container), nothing is opened. Pure.
pub(crate) fn open_plan(os: &str, uid_check: impl FnOnce() -> bool) -> OpenPlan {
    match os {
        "linux" => {
            if uid_check() {
                OpenPlan::DirectUrl
            } else {
                OpenPlan::PrintOnly
            }
        }
        "macos" | "windows" => OpenPlan::LinkFile,
        _ => OpenPlan::PrintOnly,
    }
}

/// Whether this machine's per-connection user check answers: a loopback
/// connection this process makes to itself must be reported as ours.
fn peer_uid_check_works() -> bool {
    let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:0") else { return false };
    let Ok(local) = listener.local_addr() else { return false };
    let Ok(_client) = std::net::TcpStream::connect(local) else { return false };
    let Ok((_server, peer)) = listener.accept() else { return false };
    crate::platform::loopback_peer_uid(peer, local) == Some(crate::platform::fs_at::current_uid())
}

/// Hand `url` (which carries the one-time secret) to a browser without
/// putting it on any command line: write it into an owner-only redirect page
/// in `dir` (`api_types::redirect_page`) and give `opener` the page's PATH.
/// Returns the page, for the caller to delete when the link is used or
/// expires; None (and no page left behind) when it could not be written or
/// the opener failed.
pub(crate) fn open_via_link_file(dir: &std::path::Path, url: &str, opener: &dyn Fn(&str) -> bool) -> Option<std::path::PathBuf> {
    let name = format!("dashboard-{}.html", random_hex(8));
    let path = crate::platform::fs_at::write_private_link(dir, &name, &api::redirect_page(url)).ok()?;
    let opened = path.to_str().is_some_and(|arg| opener(arg));
    if opened {
        Some(path)
    } else {
        let _ = std::fs::remove_file(&path);
        None
    }
}

pub(crate) fn json_line(port: u16, secret: &str) -> api::DashboardLine {
    api::DashboardLine { api_version: api::API_VERSION, port, url: format!("http://127.0.0.1:{port}/#k={secret}") }
}

/// `json`: a program started it (a desktop app). It opens no browser, prints
/// [`json_line`] once on stdout and nothing else there, and keeps the link off
/// stderr. The secret-for-cookie exchange is the same either way.
pub(crate) async fn dashboard_cmd(no_open: bool, port: Option<u16>, server: &str, json: bool) -> Result<()> {
    let _ = SERVER.set(server.to_string());
    if !crate::identity_flow::has_identity() && crate::devices_store::devices_load().is_empty() {
        return Err(crate::exit_codes::err(
            crate::exit_codes::ExitKind::NoIdentity,
            "nothing to manage yet: run `tunlion init` (or `tunlion join <code-or-invitation>`) first, then `tunlion dashboard`",
        ));
    }
    let listener = TcpListener::bind(("127.0.0.1", port.unwrap_or(0))).await.map_err(|e| {
        crate::exit_codes::err(crate::exit_codes::ExitKind::LocalResource, format!("could not listen on 127.0.0.1: {e}"))
    })?;
    let port = listener.local_addr()?.port();
    let secret = random_hex(32);
    let gate = Arc::new(Mutex::new(Gate::new(port, secret.clone())));
    let codes: Codes = Arc::new(Mutex::new(None));
    if json {
        // The program that started us opens it at once.
        gate.lock().unwrap().start_clock(LINK_TTL_OPENED);
        crate::ui::json_out(&serde_json::to_value(json_line(port, &secret)).unwrap_or(Value::Null));
    } else {
        let url = format!("http://127.0.0.1:{port}/#k={secret}");
        // A browser opened for the person uses the link at once.
        gate.lock().unwrap().start_clock(LINK_TTL_OPENED);
        let plan = if no_open { OpenPlan::PrintOnly } else { open_plan(std::env::consts::OS, peer_uid_check_works) };
        let (opened, link) = match plan {
            OpenPlan::PrintOnly => (false, None),
            OpenPlan::DirectUrl => (crate::platform::open_in_browser(&url), None),
            OpenPlan::LinkFile => {
                let page = crate::platform::fs_at::link_dir()
                    .and_then(|dir| open_via_link_file(&dir, &url, &|arg| crate::platform::open_in_browser(arg)));
                (page.is_some(), page)
            }
        };
        let ttl = if opened { LINK_TTL_OPENED } else { LINK_TTL_TYPED };
        if let Some(path) = link {
            gate.lock().unwrap().set_link_file(path);
            // Gone when the link expires, if nobody used it first.
            let g = gate.clone();
            tokio::spawn(async move {
                tokio::time::sleep(ttl + Duration::from_millis(100)).await;
                g.lock().unwrap().expire_link_file(std::time::Instant::now());
            });
        } else if !opened {
            gate.lock().unwrap().start_clock(ttl);
        }
        crate::ui::say(&format!(
            "  dashboard for {} {}\n  {url}\n  the link works once, within {}, on this machine. Ctrl-C stops it.",
            crate::display_name(),
            if opened { "opened in your browser" } else { "is ready: open this link in a browser on this machine" },
            if opened { "30 seconds".to_string() } else { format!("{} minutes", ttl.as_secs() / 60) },
        ));
    }

    // Close when the background service this dashboard started beside stops.
    let started_with_daemon = crate::shell_support::daemon_alive().is_some();
    let watch = async move {
        if !started_with_daemon {
            return std::future::pending::<()>().await;
        }
        // Three misses in a row, not one: a single look can miss a running
        // daemon (measured in the lab: the dashboard closed while `status`
        // still showed the daemon up), and closing is not undoable.
        let mut misses = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if crate::shell_support::daemon_alive().is_none() {
                misses += 1;
                if misses >= 3 {
                    return;
                }
            } else {
                misses = 0;
            }
        }
    };
    let serve = async {
        loop {
            let Ok((stream, _)) = listener.accept().await else { continue };
            tokio::spawn(handle(stream, gate.clone(), codes.clone()));
        }
    };
    // Started by a program (--json, stdin not a terminal): end with it. Its
    // end closes our stdin on every OS, even when it dies without a signal.
    let parent_gone = stdin_closed(json && !std::io::IsTerminal::is_terminal(&std::io::stdin()));
    tokio::select! {
        _ = serve => {}
        _ = watch => {
            crate::ui::say("  the background service stopped, so the dashboard closed. Run `tunlion up`, then `tunlion dashboard` again.");
        }
        _ = tokio::signal::ctrl_c() => {}
        _ = parent_gone => {
            // A code still waiting must not outlive the dashboard that showed
            // it. The listener closes when this returns (it is dropped).
            cancel_code(&codes);
        }
    }
    gate.lock().unwrap().drop_link_file();
    Ok(())
}

/// Resolves when stdin reaches end of file (or fails), if `watch`; never
/// otherwise. A plain thread, not tokio's stdin: a read still blocked when the
/// dashboard exits for another reason must not hold the runtime open.
async fn stdin_closed(watch: bool) {
    if !watch {
        return std::future::pending::<()>().await;
    }
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = [0u8; 512];
        let mut stdin = std::io::stdin();
        loop {
            match stdin.read(&mut buf) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Ok(0) | Err(_) => break,
                Ok(_) => {} // what a parent writes is ignored
            }
        }
        let _ = tx.send(());
    });
    let _ = rx.await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The bytes the page reads did not change when the replies became types:
    /// these are what `json!` produced before (its maps sort their keys).
    #[test]
    fn replies_keep_their_bytes() {
        let r = Resp::refuse(Refusal::NoSession);
        assert_eq!((r.status, r.reason), (401, "Unauthorized"));
        assert_eq!(
            String::from_utf8(r.body).unwrap(),
            r#"{"error":"Not signed in. Run `tunlion dashboard` again to open a new link.","ok":false}"#
        );
        let r = Resp::typed(200, &api::CommandReply::new(0, "done"));
        assert_eq!(String::from_utf8(r.body).unwrap(), r#"{"exit":0,"message":"done","ok":true}"#);
        let c: Codes = Arc::new(Mutex::new(None));
        assert_eq!(serde_json::to_string(&code_status(&c)).unwrap(), r#"{"active":false,"ok":true}"#);
        *c.lock().unwrap() = Some(CodeJob { name: "dana".into(), kind: "person".into(), ..Default::default() });
        cancel_code(&c);
        assert_eq!(
            serde_json::to_string(&code_status(&c)).unwrap(),
            r#"{"active":false,"code":null,"done":{"exit":130,"message":"Cancelled. The code no longer works.","ok":false},"kind":"person","name":"dana","ok":true,"qr":null}"#
        );
    }

    /// `dashboard --json` prints exactly this, one line: the version, the port
    /// and the link with the secret in its fragment.
    #[test]
    fn the_json_line_is_one_line_with_the_link() {
        let secret = "ab".repeat(32);
        let line = serde_json::to_value(json_line(7420, &secret)).unwrap().to_string();
        assert_eq!(line, format!(r#"{{"api_version":{},"port":7420,"url":"http://127.0.0.1:7420/#k={secret}"}}"#, api::API_VERSION));
        assert!(!line.contains('\n'));
    }

    #[test]
    fn a_body_that_does_not_fit_is_refused_before_anything_runs() {
        let mut r = req("POST", "/api/act", &[]);
        r.body = br#"{"verb":"deny","id":"3"}"#.to_vec();
        let Err(resp) = body_as::<api::ActRequest>(&r) else { panic!("a string id was accepted") };
        assert_eq!(resp.status, 400);
        r.body = b"not json".to_vec();
        assert_eq!(body_as::<api::ActRequest>(&r).ok().unwrap(), api::ActRequest::default());
    }

    fn from<T: serde::de::DeserializeOwned>(v: Value) -> T {
        serde_json::from_value(v).unwrap()
    }

    /// An /api/act body as the page sends it: the verb inside, read through the
    /// API type. A body that does not fit the type is refused like a bad value.
    fn act(mut v: Value, verb: &str, known: &dyn Fn(&str) -> bool) -> Result<Vec<String>, String> {
        v["verb"] = json!(verb);
        let a: api::ActRequest = serde_json::from_value(v).map_err(|e| e.to_string())?;
        action_argv(&a, known)
    }

    fn req(method: &str, path: &str, headers: &[(&str, &str)]) -> Req {
        Req {
            method: method.into(),
            path: path.into(),
            headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            body: Vec::new(),
        }
    }

    #[test]
    fn host_must_name_this_listener() {
        let g = Gate::new(7420, "s".repeat(64));
        assert!(g.check_site(&req("GET", "/", &[("host", "127.0.0.1:7420")])).is_ok());
        assert!(g.check_site(&req("GET", "/", &[("host", "localhost:7420")])).is_ok());
        // DNS rebinding: the attacker's name resolves to 127.0.0.1.
        assert_eq!(g.check_site(&req("GET", "/api/state", &[("host", "evil.example:7420")])), Err(Refusal::BadHost));
        assert_eq!(g.check_site(&req("GET", "/", &[("host", "127.0.0.1:7421")])), Err(Refusal::BadHost));
        assert_eq!(g.check_site(&req("GET", "/", &[])), Err(Refusal::BadHost));
    }

    #[test]
    fn cross_origin_is_refused_and_writes_need_an_origin() {
        let g = Gate::new(7420, "s".repeat(64));
        let h = ("host", "127.0.0.1:7420");
        assert_eq!(
            g.check_site(&req("POST", "/api/act", &[h, ("origin", "https://evil.example")])),
            Err(Refusal::BadOrigin)
        );
        assert_eq!(g.check_site(&req("POST", "/api/act", &[h])), Err(Refusal::BadOrigin));
        assert!(g.check_site(&req("POST", "/api/act", &[h, ("origin", "http://127.0.0.1:7420")])).is_ok());
        assert_eq!(
            g.check_site(&req("GET", "/api/state", &[h, ("sec-fetch-site", "cross-site")])),
            Err(Refusal::BadOrigin)
        );
        assert!(g.check_site(&req("GET", "/api/state", &[h, ("sec-fetch-site", "same-origin")])).is_ok());
    }

    /// A link opened for the person is good for 30 seconds; one a person
    /// copies, 10 minutes. Late is refused without counting as a wrong guess.
    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("tl-dash-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// The opener (the browser's command line) gets the page's path, never
    /// the link; the page holds the link.
    #[test]
    fn the_opener_never_sees_the_secret() {
        let dir = scratch("argv").join("links");
        let secret = "c".repeat(64);
        let url = format!("http://127.0.0.1:7420/#k={secret}");
        let seen = std::cell::RefCell::new(Vec::<String>::new());
        let page = open_via_link_file(&dir, &url, &|arg| {
            seen.borrow_mut().push(arg.to_string());
            true
        })
        .unwrap();
        let args = seen.into_inner();
        assert_eq!(args.len(), 1);
        assert!(!args[0].contains(&secret), "the opener was given the secret: {}", args[0]);
        assert_eq!(std::path::Path::new(&args[0]), page.as_path());
        assert!(std::fs::read_to_string(&page).unwrap().contains(&url));
        // An opener that fails leaves no page behind.
        assert!(open_via_link_file(&dir, &url, &|_| false).is_none());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "a failed open left a page");
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn the_link_page_goes_when_the_link_is_used_or_expires() {
        let base = scratch("page");
        let dir = base.join("links");
        let secret = "d".repeat(64);
        // Used: deleted on redemption.
        let page = open_via_link_file(&dir, "http://127.0.0.1:1/#k=x", &|_| true).unwrap();
        let mut g = Gate::new(7420, secret.clone());
        g.start_clock(LINK_TTL_OPENED);
        g.set_link_file(page.clone());
        assert!(page.exists());
        g.redeem(&secret, "t".into()).unwrap();
        assert!(!page.exists(), "the page outlived its redemption");
        // Expired: deleted when its time is up, not before.
        let page = open_via_link_file(&dir, "http://127.0.0.1:1/#k=y", &|_| true).unwrap();
        let mut g = Gate::new(7420, secret.clone());
        g.start_clock(LINK_TTL_OPENED);
        g.set_link_file(page.clone());
        let t0 = g.issued;
        g.expire_link_file(t0 + Duration::from_secs(10));
        assert!(page.exists(), "deleted before the link expired");
        g.expire_link_file(t0 + LINK_TTL_OPENED);
        assert!(!page.exists(), "the page outlived the link");
        // A late redemption also clears it.
        let page = open_via_link_file(&dir, "http://127.0.0.1:1/#k=z", &|_| true).unwrap();
        let mut g = Gate::new(7420, secret.clone());
        g.start_clock(LINK_TTL_OPENED);
        g.set_link_file(page.clone());
        let t0 = g.issued;
        assert!(g.redeem_at(&secret, "t".into(), t0 + Duration::from_secs(31)).is_err());
        assert!(!page.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Linux opens the URL directly only when its per-connection user check
    /// works, and otherwise opens nothing; macOS and Windows use the page.
    #[test]
    fn the_open_plan_per_os() {
        assert_eq!(open_plan("linux", || true), OpenPlan::DirectUrl);
        assert_eq!(open_plan("linux", || false), OpenPlan::PrintOnly, "Linux must fail closed");
        assert_eq!(open_plan("macos", || panic!("macOS does not need the probe")), OpenPlan::LinkFile);
        assert_eq!(open_plan("windows", || panic!("Windows does not need the probe")), OpenPlan::LinkFile);
        assert_eq!(open_plan("freebsd", || true), OpenPlan::PrintOnly);
        assert_eq!(open_plan("android", || true), OpenPlan::PrintOnly);
    }

    /// On Linux the probe answers on an ordinary machine (and CI): a
    /// self-connection is reported as this user's.
    #[test]
    fn the_uid_probe_answers_on_linux() {
        if std::env::consts::OS == "linux" {
            assert!(peer_uid_check_works(), "/proc/net/tcp did not name this user for a self-connection");
        }
    }

    #[test]
    fn the_link_expires() {
        let secret = "a".repeat(64);
        let mut g = Gate::new(7420, secret.clone());
        g.start_clock(LINK_TTL_OPENED);
        let t0 = g.issued;
        assert!(matches!(g.redeem_at(&secret, "t".into(), t0 + Duration::from_secs(31)), Err(Refusal::BadSecret(m)) if m.contains("expired")));
        assert_eq!(g.bad_secrets, 0, "a late link is not a wrong one");
        assert_eq!(g.redeem_at(&secret, "t".into(), t0 + Duration::from_secs(29)).unwrap(), "t");

        let mut g = Gate::new(7420, secret.clone());
        g.start_clock(LINK_TTL_TYPED);
        let t0 = g.issued;
        assert!(g.redeem_at(&secret, "u".into(), t0 + Duration::from_secs(9 * 60)).is_ok());
        let mut g = Gate::new(7420, secret.clone());
        g.start_clock(LINK_TTL_TYPED);
        let t0 = g.issued;
        assert!(g.redeem_at(&secret, "u".into(), t0 + Duration::from_secs(11 * 60)).is_err());
        assert!(LINK_TTL_OPENED <= Duration::from_secs(30));
    }

    #[test]
    fn the_secret_works_once_and_a_wrong_one_never() {
        let secret = "a".repeat(64);
        let mut g = Gate::new(7420, secret.clone());
        assert!(matches!(g.redeem(&"b".repeat(64), "t0".into()), Err(Refusal::BadSecret(_))));
        assert!(matches!(g.redeem("", "t0".into()), Err(Refusal::BadSecret(_))));
        let tok = g.redeem(&secret, "tok1".into()).unwrap();
        assert_eq!(tok, "tok1");
        // Second use of the same secret is refused.
        assert!(matches!(g.redeem(&secret, "tok2".into()), Err(Refusal::BadSecret(_))));
        let with = req("GET", "/api/state", &[("cookie", "x=1; tl_dash=tok1")]);
        assert!(g.has_session(&with));
        assert!(!g.has_session(&req("GET", "/api/state", &[("cookie", "tl_dash=tok2")])));
        assert!(!g.has_session(&req("GET", "/api/state", &[])));
    }

    #[test]
    fn too_many_wrong_secrets_lock_it() {
        let secret = "a".repeat(64);
        let mut g = Gate::new(7420, secret.clone());
        for _ in 0..MAX_BAD_SECRETS {
            let _ = g.redeem(&"b".repeat(64), "t".into());
        }
        assert!(matches!(g.redeem(&secret, "t".into()), Err(Refusal::BadSecret(_))));
    }

    #[test]
    fn actions_take_only_known_devices_and_shaped_values() {
        let known = |n: &str| n == "laptop" || n == "web-vps";
        let a = act(json!({"device": "laptop", "cap": "shell"}), "grant", &known).unwrap();
        assert_eq!(a, ["grant", "laptop", "shell", "-y"]);
        assert!(act(json!({"device": "--all", "cap": "shell"}), "grant", &known).is_err());
        assert!(act(json!({"device": "nobody", "cap": "shell"}), "grant", &known).is_err());
        assert!(act(json!({"device": "laptop", "cap": "--yes"}), "grant", &known).is_err());
        assert!(act(json!({"device": "laptop", "cap": "shell; rm -rf /"}), "grant", &known).is_err());
        assert!(act(json!({}), "reset", &known).is_err());
        let a = act(json!({"id": 3, "cap": "shell", "for": "1d"}), "approve", &known).unwrap();
        assert_eq!(a, ["requests", "approve", "3", "--allow", "shell", "--for", "1d", "-y"]);
        assert!(act(json!({"id": 3, "cap": "shell", "for": "forever"}), "approve", &known).is_err());
        // No end only with the page's explicit confirm (#881 review).
        assert!(act(json!({"id": 3, "cap": "shell", "for": "never"}), "approve", &known).is_err());
        assert!(act(json!({"id": 3, "cap": "shell", "for": "never", "confirm": false}), "approve", &known).is_err());
        let a = act(json!({"id": 3, "cap": "shell", "for": "never", "confirm": true}), "approve", &known).unwrap();
        assert_eq!(a, ["requests", "approve", "3", "--allow", "shell", "--for", "never", "-y"]);
        // At most a year, as the page offers.
        assert!(act(json!({"id": 3, "cap": "shell", "for": "366d"}), "approve", &known).is_err());
        assert!(act(json!({"id": 3, "cap": "shell", "for": "365d"}), "approve", &known).is_ok());
        let a = act(json!({"id": 3, "cap": "shell", "for": "2w"}), "approve", &known).unwrap();
        assert_eq!(a, ["requests", "approve", "3", "--allow", "shell", "--for", "2w", "-y"]);
        assert!(act(json!({"id": "3", "cap": "shell", "for": "1d"}), "approve", &known).is_err());
        assert_eq!(
            act(json!({"device": "laptop", "cap": "shell", "for": "7d"}), "extend", &known).unwrap(),
            ["grant", "laptop", "shell", "--for", "7d", "-y"]
        );
        // No end needs the page's explicit confirm here too, as for approve.
        assert!(act(json!({"device": "laptop", "cap": "shell", "for": "never"}), "extend", &known).is_err());
        assert_eq!(
            act(json!({"device": "laptop", "cap": "shell", "for": "never", "confirm": true}), "extend", &known).unwrap(),
            ["grant", "laptop", "shell", "--for", "never", "-y"]
        );
        for bad in [
            json!({"device": "laptop", "cap": "shell", "for": "forever"}),
            json!({"device": "laptop", "cap": "shell", "for": "--on"}),
            json!({"device": "laptop", "cap": "shell"}),
            json!({"device": "nobody", "cap": "shell", "for": "1d"}),
            json!({"device": "laptop", "cap": "--tag", "for": "1d"}),
        ] {
            assert!(act(bad.clone(), "extend", &known).is_err(), "{bad}");
        }
        assert_eq!(act(json!({"device": "web-vps"}), "cut", &known).unwrap(), ["demote", "web-vps", "--to", "cut", "-y"]);
        assert_eq!(act(json!({"device": "laptop"}), "promote", &known).unwrap(), ["promote", "laptop", "-y"]);
        assert_eq!(
            act(json!({"device": "laptop", "to": "cut"}), "demote", &known).unwrap(),
            ["demote", "laptop", "--to", "cut", "-y"]
        );
        assert!(act(json!({"device": "laptop", "to": "--json"}), "promote", &known).is_err());
        assert!(act(json!({"device": "nobody"}), "promote", &known).is_err());
        assert_eq!(
            act(json!({"invite": "0123456789ab"}), "withdraw", &known).unwrap(),
            ["add", "--withdraw", "0123456789ab", "-y"]
        );
        assert!(act(json!({"invite": "--yes"}), "withdraw", &known).is_err());
        assert!(act(json!({"invite": "ci"}), "withdraw", &known).is_err());
        assert!(act(json!({"invite": "0123456789AB"}), "withdraw", &known).is_err());
        assert!(act(json!({}), "withdraw", &known).is_err());
    }

    #[test]
    fn invitations_are_shaped() {
        let out = std::path::Path::new("/tmp/x.txt");
        let a = invite_argv(&from(json!({"kind": "person", "name": "dana", "expires": "3d", "allow": ["transfer", "shell"]})), out).unwrap();
        assert_eq!(a, ["add", "--for", "person", "--name", "dana", "--allow", "transfer,shell", "--expires", "3d", "--out", "/tmp/x.txt", "-y"]);
        assert!(invite_argv(&from(json!({"kind": "admin", "name": "dana", "expires": "3d"})), out).is_err());
        assert!(invite_argv(&from(json!({"kind": "person", "name": "-x", "expires": "3d"})), out).is_err());
        assert!(invite_argv(&from(json!({"kind": "person", "name": "dana", "expires": "0d"})), out).is_err());
        assert!(invite_argv(&from(json!({"kind": "person", "name": "dana", "expires": "3d", "allow": ["a,b"]})), out).is_err());
    }

    #[test]
    fn codes_are_shaped() {
        let a = code_argv(&from(json!({"kind": "person", "name": "dana"})), "brave-otter").unwrap();
        assert_eq!(a, ["add", "--for", "person", "--name", "dana", "--word", "brave-otter"]);
        assert!(code_argv(&from(json!({"kind": "runner", "name": "dana"})), "w").is_err());
        assert!(code_argv(&from(json!({"kind": "device", "name": "--yes"})), "w").is_err());
    }

    #[test]
    fn requests_parse_and_bodies_are_capped() {
        let raw = b"POST /api/act HTTP/1.1\r\nHost: 127.0.0.1:1\r\nContent-Length: 2\r\n\r\n{}";
        let (r, total) = parse_request(raw).unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(total, raw.len());
        let big = format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_BODY + 1);
        assert!(parse_request(big.as_bytes()).is_none());
    }
}
