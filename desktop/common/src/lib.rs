//! What the tray process and the window process share:
//! - where the bundled binaries and the state files are;
//! - how `tunlion` is run (always as a child process, never linked);
//! - the small files the two processes use to talk to each other.
//!
//! The two processes are:
//! - `tunlion-tray`, the idle process: tray icon, native menu and daemon
//!   lifecycle. It starts at login.
//! - `tunlion-popover`, the native popover and window (Slint), started by
//!   the tray while one of them is open.
//! - `tunlion-desktop`, the Tauri process. It runs only while the Send window
//!   is open, and is also the launcher and the updater.

use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The wire types of the CLI's JSON lines. This is the same file the CLI
/// compiles, so neither side can drift from the other.
#[allow(dead_code, unused_imports)]
#[path = "../../../cli/src/api_types.rs"]
pub mod api_types;
/// A signed request in words: the one copy the CLI and the phone use too.
#[path = "../../../cli/src/request_words.rs"]
pub mod request_words;
/// "Let someone in": the preview and the command, shared with the phone.
#[path = "../../../cli/src/let_in.rs"]
pub mod let_in;
/// The section of a listed device (its heading, whether it is yours): the
/// file the CLI lists by and the phone's core reads too.
#[path = "../../../cli/src/device_section.rs"]
pub mod device_section;
/// THE shape of an answer from tunlion: answered, refused with its words,
/// or no answer with the reason. The same file the client crate compiles.
#[path = "../../../crates/tunlion-client/src/reply.rs"]
pub mod reply;
pub use reply::{DaemonReply, NoAnswer};
/// "Is this one of your devices?" between `add --json` and the window: the
/// lines the CLI reads, from the one file the CLI compiles.
#[path = "../../../crates/filament-peerloop/src/own_confirm.rs"]
pub mod own_confirm;
/// The one version order, from the one shared file.
pub mod version_order {
    pub use crate::api_types::Version;
}

pub use api_types::API_VERSION;

pub mod access;
pub mod answer;
pub mod grants;
pub mod length;
pub mod request_ux;
pub mod which_cli;

/// Text another device chose (its name, its mesh name, its groups), made
/// safe to draw: control and format characters (escapes, carriage returns,
/// bidi overrides and isolates, zero-width marks) removed, trimmed, at most
/// 64 characters. The core's `own_enrol::claimed_name` rule. A name that
/// needed cleaning is addressed by its cleaned form, so it fails safe (no
/// such device) rather than reaching a look-alike. Pure.
pub fn safe_text(raw: &str) -> String {
    clean_line(raw).chars().take(64).collect()
}

/// A line the CLI said (a refusal, a rule's sentence), with the same
/// characters removed as [`safe_text`] but never cut short: a refusal is
/// said in full. Pure.
pub fn clean_line(raw: &str) -> String {
    let format = |c: char| matches!(c, '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}');
    let cleaned: String = raw.chars().filter(|c| !c.is_control() && !format(*c)).collect();
    cleaned.trim().to_string()
}

/// Why a CLI command said no: the `--json` failure envelope's
/// `error.message` (`{"ok":false,"verb":..,"error":{code,exit,message}}`,
/// the CLI's `exit_codes::json_error`), cleaned as [`clean_line`]. None when
/// the document carries no message. Every reading of a CLI refusal goes
/// through this one. Pure.
pub fn cli_error(v: &serde_json::Value) -> Option<String> {
    v.pointer("/error/message").and_then(serde_json::Value::as_str).map(clean_line).filter(|m| !m.is_empty())
}

/// A CLI sentence made fit to draw: any run of 16 or more hex digits (a whole
/// device key, as `pending --json` summaries carry them, or the 20-digit key
/// name a key-joined device is listed under) becomes the short, labelled form
/// people see elsewhere, "key 81eb 37bf". Pure.
pub fn plain_keys(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_hexdigit() {
            let mut j = i;
            while j < b.len() && b[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j - i >= 16 {
                out.push_str(&format!("key {} {}", &s[i..i + 4], &s[i + 4..i + 8]));
            } else {
                out.push_str(&s[i..j]);
            }
            i = j;
        } else {
            let c = s[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

#[cfg(test)]
mod cli_error_tests {
    use super::cli_error;
    use serde_json::json;

    #[test]
    fn a_refusal_is_the_envelopes_message() {
        let m = "refused: without a terminal, a join key is made only with Touch ID or your Mac password, through a key this device does not hold; run `tunlion join-key create` at its terminal, or pass --phrase-file -";
        let v = json!({"ok": false, "verb": "join-key", "error": {"code": "denied", "exit": 4, "message": m}});
        assert_eq!(cli_error(&v).as_deref(), Some(m));
        assert_eq!(cli_error(&json!({"ok": false, "error": {"message": " a\u{202E}b\n"}})).as_deref(), Some("ab"));
        assert_eq!(cli_error(&json!({"ok": false, "error": "flat"})), None, "only the envelope's message");
        assert_eq!(cli_error(&json!({"ok": false, "error": {"message": " "}})), None);
    }
}

#[cfg(test)]
mod plain_keys_tests {
    use super::plain_keys;

    #[test]
    fn a_whole_key_becomes_a_short_labelled_one() {
        let k = "81eb37bf".repeat(8);
        assert_eq!(plain_keys(&format!("enrol {k} (until revoked)")), "enrol key 81eb 37bf (until revoked)");
        assert_eq!(plain_keys(&format!("freeze {k}, remove {k}")), "freeze key 81eb 37bf, remove key 81eb 37bf");
    }

    #[test]
    fn a_key_name_of_twenty_digits_becomes_one_too() {
        assert_eq!(plain_keys("a37209b71d07e82b0b83"), "key a372 09b7");
    }

    #[test]
    fn ordinary_words_and_short_hex_stay() {
        for s in ["Freeze old-laptop", "dead beef cafe", "from sam may open a shell on dvps until 4 Dec 15:30", "d\u{e9}j\u{e0} vu \u{2014} caf\u{e9}"] {
            assert_eq!(plain_keys(s), s);
        }
    }
}

/// The binaries ship side by side in one directory, on every platform:
/// - Windows: the install dir;
/// - macOS: `tunlion.app/Contents/MacOS`, the popover and the app window
///   included (only the tray runs from its own helper app, see
///   [`TRAY_HELPER`]);
/// - .deb and .rpm: `/usr/bin`;
/// - AppImage: its `usr/bin`.
///
/// Called from the tray's helper app on macOS, this is still the main
/// bundle's `Contents/MacOS`, where `tunlion` and `tunlion-desktop` are.
pub fn exe_dir() -> PathBuf {
    let own = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    if cfg!(target_os = "macos") {
        if let Some(main) = main_dir_from_helper(&own) {
            return main;
        }
    }
    own
}

/// The tray's helper app inside the macOS bundle, relative to `Contents`.
/// It has its own Info.plist (`com.autumated.tunlion.tray`, LSUIElement)
/// and its own signature. The tray used to be a second binary in
/// `Contents/MacOS` that the main app exec'd into; on macOS 26 such a
/// process, still carrying the main app's LaunchServices identity, gets no
/// menu-bar item (CI reproduces it: scripts/macos-tray-check.sh, run C2).
pub const TRAY_HELPER: &str = "Helpers/tunlion-tray.app";

/// `X.app/Contents/Helpers/Y.app/Contents/MacOS` -> `X.app/Contents/MacOS`.
/// None for any other directory.
pub fn main_dir_from_helper(dir: &Path) -> Option<PathBuf> {
    if dir.file_name()? != "MacOS" {
        return None;
    }
    let contents = dir.parent()?;
    if contents.file_name()? != "Contents" {
        return None;
    }
    let helper = contents.parent()?;
    if helper.extension()? != "app" {
        return None;
    }
    let helpers = helper.parent()?;
    if helpers.file_name()? != "Helpers" {
        return None;
    }
    let outer = helpers.parent()?;
    if outer.file_name()? != "Contents" {
        return None;
    }
    Some(outer.join("MacOS"))
}

/// macOS: the tray's executable inside its helper app, for the main
/// bundle's `Contents/MacOS` directory `main_dir`.
pub fn helper_tray_exe(main_dir: &Path) -> Option<PathBuf> {
    let contents = main_dir.parent()?;
    Some(contents.join(TRAY_HELPER).join("Contents").join("MacOS").join("tunlion-tray"))
}

fn exe_name(base: &str) -> String {
    if cfg!(windows) { format!("{base}.exe") } else { base.to_string() }
}

/// The bundled `tunlion` (the sidecar). `TUNLION_DESKTOP_CLI` overrides it,
/// for development and for the weight measurements. Commands run through
/// [`which_cli::command_exe`], which may be the attached daemon's own,
/// newer binary instead (#899); `up` always runs this one.
pub fn cli_exe() -> PathBuf {
    if let Some(p) = std::env::var_os("TUNLION_DESKTOP_CLI") {
        return PathBuf::from(p);
    }
    exe_dir().join(exe_name("tunlion"))
}

/// The Tauri process.
pub fn ui_exe() -> PathBuf {
    exe_dir().join(exe_name("tunlion-desktop"))
}

/// The tray process. On macOS it is the main executable of the helper app
/// (TRAY_HELPER) when the app is bundled; a development build, with no
/// bundle around it, runs the one next to this binary.
pub fn tray_exe() -> PathBuf {
    let dir = exe_dir();
    if cfg!(target_os = "macos") {
        if let Some(p) = helper_tray_exe(&dir).filter(|p| p.is_file()) {
            return p;
        }
    }
    dir.join(exe_name("tunlion-tray"))
}

/// The popover and the app window (`tunlion-popover`, Slint): with the
/// app's other binaries ([`exe_dir`]). On macOS that is the main bundle's
/// `Contents/MacOS`, never the tray's helper app, so the window runs under
/// the main app's identity (`com.autumated.tunlion.desktop`, "tunlion",
/// the app icon). The main app is an LSUIElement bundle: the popover
/// (Accessory) has no Dock tile, and the window (Regular) has exactly one,
/// the app's own, which a click on tunlion.app brings forward. From the
/// helper the window would be a second app, "tunlion-tray", in the Dock.
pub fn popover_exe() -> PathBuf {
    let own = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    popover_exe_for(&own)
}

/// The popover's path for a caller running from `own` (its directory):
/// the main bundle's `Contents/MacOS` when `own` is the tray's helper app,
/// else `own`. Pure.
pub fn popover_exe_for(own: &Path) -> PathBuf {
    main_dir_from_helper(own).unwrap_or_else(|| own.to_path_buf()).join(exe_name("tunlion-popover"))
}

/// The app's processes, for the one Dock decision ([`shows_in_dock`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// `tunlion-popover`: the popover under the tray icon.
    Popover,
    /// `tunlion-popover --window`: the app window.
    Window,
    /// `tunlion-desktop --send`: the Send window.
    Send,
    /// `tunlion-desktop --check-update`: no window.
    Updater,
    /// `tunlion-tray`, in its own LSUIElement helper app.
    Tray,
}

/// macOS: whether a process of the app is a Dock app (activation policy
/// Regular) or not (Accessory). Every process that can ask for a tile runs
/// from the main bundle, an LSUIElement bundle (src-tauri/Info.plist), so
/// the only tile is the app's own, "tunlion", and only while a window is
/// open. Pure.
pub fn shows_in_dock(role: Role) -> bool {
    matches!(role, Role::Window | Role::Send)
}

/// Per-user state for the app (never the CLI's config dir, which belongs to
/// `tunlion`). `TUNLION_DESKTOP_STATE` overrides it for tests.
pub fn state_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("TUNLION_DESKTOP_STATE") {
        return PathBuf::from(p);
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or(home)
    } else if cfg!(target_os = "macos") {
        home.join("Library").join("Application Support")
    } else {
        std::env::var_os("XDG_STATE_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".local").join("state"))
    };
    base.join("tunlion-desktop")
}

pub fn state_file(name: &str) -> PathBuf {
    state_dir().join(name)
}

/// Write `bytes` to `path` through a temp file and a rename, so a reader never
/// sees half a file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    // Owner-only, like the state dir (private_state_dir).
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    {
        use std::io::Write;
        let mut f = o.open(&tmp)?;
        f.write_all(bytes)?;
    }
    std::fs::rename(&tmp, path)
}

/// Create the state dir and make it owner-only (0700 on Unix; on Windows
/// it is under the user's own %LOCALAPPDATA%). The tray calls this at start.
pub fn private_state_dir() -> std::io::Result<PathBuf> {
    let d = state_dir();
    std::fs::create_dir_all(&d)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(d)
}

pub fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

pub fn write_json<T: Serialize>(path: &Path, v: &T) -> std::io::Result<()> {
    write_atomic(path, &serde_json::to_vec(v).unwrap_or_default())
}

// ---------------------------------------------------------------------------
// Running tunlion

/// A `tunlion` command with the environment every child of the app gets:
/// - no prompts;
/// - no colour;
/// - no console window on Windows.
///
/// HOME and the user are inherited unchanged: the app never elevates.
///
/// It runs [`which_cli::command_exe`]: the attached daemon's own binary when
/// the tray checked it and it is newer than the sidecar, else the sidecar.
pub fn cli_command(args: &[&str]) -> Command {
    command_with(&which_cli::command_exe(), args)
}

/// `tunlion ARGS` with the bundled binary, whatever the attached daemon
/// runs: for `up`, which starts the daemon this app owns.
pub fn sidecar_command(args: &[&str]) -> Command {
    command_with(&cli_exe(), args)
}

fn command_with(exe: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(exe);
    c.args(args)
        .env("TUNLION_NONINTERACTIVE", "1")
        .env("TUNLION_COLOR", "never")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null());
    no_window(&mut c);
    c
}

/// Start `c` in a console of its own that it really uses: on Windows a new
/// console (CREATE_NEW_CONSOLE) with NULL standard handles, so the child
/// takes the new console's. std always passes the three handles: NUL
/// (`Stdio::null`) or the handles inherited from a GUI parent the tray
/// started with NUL would leave `tl shell` reading EOF in a blank window
/// (measured on a Windows runner: GetConsoleMode fails on those, succeeds
/// with NULL handles). Elsewhere it is [`no_window`] with null stdio.
pub fn own_console(c: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::io::FromRawHandle;
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        c.creation_flags(CREATE_NEW_CONSOLE);
        // SAFETY: a NULL handle owns nothing; std passes it as is, and the
        // new console replaces it.
        unsafe {
            c.stdin(Stdio::from_raw_handle(std::ptr::null_mut()))
                .stdout(Stdio::from_raw_handle(std::ptr::null_mut()))
                .stderr(Stdio::from_raw_handle(std::ptr::null_mut()));
        }
    }
    #[cfg(not(windows))]
    {
        no_window(c);
        c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    }
}

/// Keep a console (and its conhost.exe) away from every child on Windows.
pub fn no_window(c: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS: no console at all. CREATE_NO_WINDOW still gives
        // every console child its own hidden conhost.exe (about 7 MB each,
        // measured on the first Windows CI run). Pipes and files still work.
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        c.creation_flags(DETACHED_PROCESS);
    }
    #[cfg(not(windows))]
    let _ = c;
}

/// How a `tunlion` run that finished said no: its non-zero exit code and
/// what it printed (stdout, then stderr for [`run_cli_said`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exited {
    pub code: i32,
    pub out: String,
}

impl std::fmt::Display for Exited {
    /// The CLI's own words for it: the `--json` failure envelope's message
    /// ([`cli_error`]), else what it printed, else its exit code.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let envelope = self.out.lines().rev().find_map(|l| serde_json::from_str::<serde_json::Value>(l.trim()).ok().filter(serde_json::Value::is_object));
        if let Some(m) = envelope.as_ref().and_then(cli_error) {
            return f.write_str(&m);
        }
        match clean_line(self.out.trim()) {
            s if s.is_empty() => write!(f, "tunlion said no (exit {})", self.code),
            s => f.write_str(&s),
        }
    }
}

/// What a finished `tunlion` run said: `Answered(stdout)` on exit 0,
/// `Refused(Exited)` on any other exit, `NoAnswer` when it could not be
/// started or overran its limit.
pub type Ran = DaemonReply<String, Exited>;

/// Run `tunlion ARGS`, wait at most `limit`, and say how it ended. A command
/// that overruns is killed: a hung CLI must never hang the tray.
pub fn run_cli(args: &[&str], limit: Duration) -> Ran {
    run_cmd(cli_command(args), limit)
}

/// [`run_cli`] with a given binary (`--version` of a candidate).
pub fn run_exe(exe: &Path, args: &[&str], limit: Duration) -> Ran {
    run_cmd(command_with(exe, args), limit)
}

/// The three ways a finished run is read, from its exit code (None: it was
/// killed at its limit) and what it printed. Pure.
pub fn ran(code: Option<i32>, out: String) -> Ran {
    match code {
        None => DaemonReply::NoAnswer(NoAnswer::TimedOut),
        Some(0) => DaemonReply::Answered(out),
        Some(code) => DaemonReply::Refused(Exited { code, out }),
    }
}

/// Wait for `child` at most `limit`: its exit code, or None when it was
/// killed at the limit.
fn wait_bounded(child: &mut std::process::Child, limit: Duration) -> Option<i32> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return Some(st.code().unwrap_or(-1)),
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(15)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn run_cmd(mut cmd: Command, limit: Duration) -> Ran {
    let Ok(mut child) = cmd.stdout(Stdio::piped()).stderr(Stdio::null()).spawn() else {
        return DaemonReply::NoAnswer(NoAnswer::CouldNotStart);
    };
    let Some(mut out) = child.stdout.take() else {
        let _ = child.kill();
        return DaemonReply::NoAnswer(NoAnswer::CouldNotStart);
    };
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let code = wait_bounded(&mut child, limit);
    ran(code, if code.is_some() { reader.join().unwrap_or_default() } else { String::new() })
}

/// Like [`run_cli`], with what it said on stderr after its stdout: the
/// CLI's human replies (`requests approve`: what was granted, until when, or
/// that the device already held it) go to stderr.
pub fn run_cli_said(args: &[&str], limit: Duration) -> Ran {
    let Ok(mut child) = cli_command(args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() else {
        return DaemonReply::NoAnswer(NoAnswer::CouldNotStart);
    };
    let read = |mut r: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = r.read_to_string(&mut s);
            s
        })
    };
    let (Some(o), Some(e)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        return DaemonReply::NoAnswer(NoAnswer::CouldNotStart);
    };
    let out = read(Box::new(o));
    let err = read(Box::new(e));
    let code = wait_bounded(&mut child, limit);
    let mut said = String::new();
    if code.is_some() {
        said = out.join().unwrap_or_default();
        said.push_str(&err.join().unwrap_or_default());
    }
    ran(code, said)
}

/// `tunlion ARGS --json`'s answer: the last JSON document it printed on
/// stdout, whatever its exit. Its `--json` failure envelope
/// (`{"ok":false,"error":{"message":..}}`, or a plain `error`/`err` string)
/// is a refusal with that message; output with no JSON is `Mismatch`.
pub fn run_json(args: &[&str], limit: Duration) -> DaemonReply<serde_json::Value> {
    match run_cli(args, limit) {
        DaemonReply::Answered(out) | DaemonReply::Refused(Exited { out, .. }) => json_answer(&out),
        DaemonReply::NoAnswer(n) => DaemonReply::NoAnswer(n),
    }
}

/// `tunlion ARGS --json` for a verb whose document is its answer even when
/// it says `ok: false` (`status --json` reports a daemon that is down with
/// its fields and a `not_running` error): the last JSON document, as it
/// is. No JSON is `Mismatch`; no answer says why.
pub fn run_json_document(args: &[&str], limit: Duration) -> DaemonReply<serde_json::Value> {
    match run_cli(args, limit) {
        DaemonReply::Answered(out) | DaemonReply::Refused(Exited { out, .. }) => match last_json(&out) {
            Some(v) => DaemonReply::Answered(v),
            None => DaemonReply::NoAnswer(NoAnswer::Mismatch),
        },
        DaemonReply::NoAnswer(n) => DaemonReply::NoAnswer(n),
    }
}

/// The JSON document `--json` printed: the whole output, else its last
/// line that parses (some verbs print NDJSON lines). Pure.
fn last_json(out: &str) -> Option<serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(out.trim())
        .ok()
        .or_else(|| out.lines().rev().find_map(|l| serde_json::from_str::<serde_json::Value>(l.trim()).ok()))
}

/// `requests --json`, read now: the report, the CLI's refusal, or why no
/// answer came (a report this build cannot read is `Mismatch`).
pub fn read_requests(limit: Duration) -> DaemonReply<api_types::RequestsReport> {
    match run_json(&["requests", "--json"], limit) {
        DaemonReply::Answered(v) => match serde_json::from_value(v) {
            Ok(r) => DaemonReply::Answered(r),
            Err(_) => DaemonReply::NoAnswer(NoAnswer::Mismatch),
        },
        DaemonReply::Refused(why) => DaemonReply::Refused(why),
        DaemonReply::NoAnswer(n) => DaemonReply::NoAnswer(n),
    }
}

/// Read what `--json` printed. Pure.
pub fn json_answer(out: &str) -> DaemonReply<serde_json::Value> {
    let Some(v) = last_json(out) else { return DaemonReply::NoAnswer(NoAnswer::Mismatch) };
    if v.get("ok").and_then(serde_json::Value::as_bool) == Some(false) {
        let said = cli_error(&v)
            .or_else(|| v.get("error").and_then(serde_json::Value::as_str).map(clean_line))
            .or_else(|| v.get("err").and_then(serde_json::Value::as_str).map(clean_line))
            .filter(|m| !m.is_empty());
        if let Some(said) = said {
            return DaemonReply::Refused(said);
        }
    }
    DaemonReply::Answered(v)
}

/// What `tunlion status --json` says about the daemon.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DaemonStatus {
    pub running: bool,
    pub responding: bool,
    pub pid: Option<u32>,
    /// Canonical health state from `status --json` (`"serving"`, `"starting"`,
    /// `"stalled_loop"`, `"not_running"`).
    pub health: Option<String>,
    /// From #850: the build the running daemon reports. None from an older
    /// daemon that does not report one.
    pub info: Option<api_types::DaemonInfo>,
}

impl DaemonStatus {
    /// Usable: serving according to `daemon_health` (`health == "serving"`).
    pub fn up(&self) -> bool {
        match self.health.as_deref() {
            Some(h) => h == "serving",
            None => self.running && self.responding,
        }
    }

    pub fn is_stalled(&self) -> bool {
        self.health.as_deref() == Some("stalled_loop")
    }

    /// Why the attached daemon should be restarted on the bundled binary,
    /// in one plain line, or None when it is current.
    pub fn outdated(&self) -> Option<String> {
        match &self.info {
            None if self.up() => Some("Running tunlion is older than this app".into()),
            None => None,
            Some(i) if i.api_version < API_VERSION => {
                Some(format!("Running tunlion ({}) is older than this app", i.version))
            }
            Some(i) if i.stale_binary => Some(format!("Running tunlion ({}) needs a restart", i.version)),
            Some(_) => None,
        }
    }
}

pub fn parse_status(v: &serde_json::Value) -> DaemonStatus {
    // `status --json` prints its fields at the top level. Some verbs wrap them
    // in `data`, so accept both.
    let d = v.get("data").filter(|d| d.is_object()).unwrap_or(v);
    DaemonStatus {
        running: d.get("running").and_then(|x| x.as_bool()).unwrap_or(false),
        responding: d.get("responding").and_then(|x| x.as_bool()).unwrap_or(false),
        pid: d.get("pid").and_then(|x| x.as_u64()).map(|p| p as u32),
        health: d.get("health").and_then(|x| x.as_str()).map(str::to_string),
        info: d.get("daemon").and_then(|x| serde_json::from_value(x.clone()).ok()),
    }
}

/// What `tunlion status --json` says, or why it said nothing.
pub fn daemon_status() -> DaemonReply<DaemonStatus> {
    let st = run_json_document(&["status", "--json"], Duration::from_secs(8)).map(|v| parse_status(&v));
    if matches!(st, DaemonReply::NoAnswer(_)) && which_cli::chosen().is_some() {
        // The daemon's binary did not answer (removed, replaced by
        // something else): back to the sidecar, which the next decision
        // starts from.
        which_cli::set_chosen(None);
        return run_json_document(&["status", "--json"], Duration::from_secs(8)).map(|v| parse_status(&v));
    }
    st
}

// ---------------------------------------------------------------------------
// Files the two processes exchange, all in state_dir()

/// Written by the tray on every poll and read by the window process.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Shared {
    /// "app": the daemon was started by this app and stops when it quits.
    /// "cli": an existing `tunlion up` was attached and keeps running.
    /// "stopped": no daemon.
    pub mode: String,
    /// True when no StatusNotifierWatcher is on the session bus (vanilla
    /// GNOME), so the app has no icon and works through its window.
    pub no_tray: bool,
    /// The attached daemon's binary the tray runs commands with (#899), so
    /// the popover and the window process run the same one (each checks the
    /// file again first). None: the bundled one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli: Option<String>,
    /// Start at login, as the tray last read it (None: not managed here).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autostart: Option<bool>,
}

/// Preferences that outlive a run.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Prefs {
    #[serde(default)]
    pub first_close_seen: bool,
    /// Start at login was set up once (it is on by default, and later
    /// changes are the person's).
    #[serde(default)]
    pub autostart_initialized: bool,
    #[serde(default)]
    pub no_tray_hint_seen: bool,
    #[serde(default)]
    pub last_update_check: u64,
    /// The first run's popover was shown (the owner's Q6: once, anchored to
    /// the icon; the window instead where there is no tray).
    #[serde(default)]
    pub first_run_seen: bool,
    /// The terminal "Open a shell" starts (the owner's Q4: a setting picks
    /// the terminal), as the window's Settings offers it. None: the system
    /// default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<String>,
}

/// Windows: put `child` in a Job Object that kills its members when the
/// last handle to it closes, which is when this process ends.
#[cfg(windows)]
fn die_with_us(child: &std::process::Child) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    static JOB: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let job = *JOB.get_or_init(|| unsafe {
        let j = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            j,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        j as usize
    });
    unsafe {
        AssignProcessToJobObject(job as _, child.as_raw_handle() as _);
    }
}

/// Start `cmd` as a child that ends with this process: on Linux the death
/// signal (SIGTERM) follows the spawning THREAD, so call it from one that
/// lives as long as the child should; on Windows a kill-on-close Job Object
/// ends it. Elsewhere the caller ends it (`stop`); Make a code also holds
/// the child's stdin, whose close withdraws the code on every OS.
pub fn spawn_tied(mut cmd: Command) -> std::io::Result<std::process::Child> {
    #[cfg(target_os = "linux")]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    #[cfg(windows)]
    die_with_us(&child);
    Ok(child)
}

/// How long a child gets to end by itself once its stdin is closed, before
/// it is ended (Windows has no SIGTERM: the kill runs no exit path).
pub const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// End a child the way `tunlion down` ends a daemon. First its stdin closes,
/// which a waiting CLI reads as Cancel on every OS (it withdraws an ask, then
/// exits). Then SIGTERM on Unix, so it can run its own exit path; on
/// Windows, a short wait for it to end by itself, then the kill.
pub fn stop(child: &mut std::process::Child) {
    drop(child.stdin.take());
    #[cfg(windows)]
    {
        let until = std::time::Instant::now() + STOP_GRACE;
        while std::time::Instant::now() < until {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    #[cfg(unix)]
    {
        // SAFETY: a signal to our own child's pid, which is not reaped yet.
        if unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) } == 0 {
            return;
        }
    }
    let _ = child.kill();
}

pub fn prefs() -> Prefs {
    read_json(&state_file("prefs.json")).unwrap_or_default()
}

pub fn save_prefs(p: &Prefs) {
    let _ = write_json(&state_file("prefs.json"), p);
}

/// The popover, the window or the launcher asks the tray to open something
/// by writing this file, one line: `window ROUTE` (the native window on a
/// screen), `send` or `code`.
pub const OPEN_VIEW_REQUEST: &str = "open-view.request";

/// The native window asks the tray to start tunlion (its "Start tunlion"
/// banner) by creating this.
pub const START_REQUEST: &str = "start.request";
/// The native window changes one of the tray's settings by writing this,
/// one line: `login on|off`. The tray applies it.
pub const TRAY_SET_REQUEST: &str = "tray-set.request";

/// A running window is asked to come to the front, on the deep link this
/// file holds (one line: `device=studio`, `requests`, `code`, or empty),
/// instead of another window starting ([`hand_route`]).
pub const WINDOW_ROUTE_REQUEST: &str = "window-route.request";

/// Held by the native window process while it runs: there is one window.
pub const WINDOW_LOCK: &str = "window.lock";

/// Ask the running window to come to the front on `route`. The one place a
/// deep link is handed to a window that already runs: the tray's (its live
/// child) and a second window start's ([`claim_window`]).
pub fn hand_route(route: &str) -> std::io::Result<()> {
    hand_route_in(&state_dir(), route)
}

fn hand_route_in(dir: &Path, route: &str) -> std::io::Result<()> {
    write_atomic(&dir.join(WINDOW_ROUTE_REQUEST), route.trim().as_bytes())
}

/// This process is the window while it holds this; it is let go when the
/// process ends.
pub struct WindowLock(#[allow(dead_code)] Option<std::fs::File>);

/// The native window process's first step: hold the window, or, when a
/// window already runs, hand it `route` ([`hand_route`]) and get None: this
/// process then exits, so a deep link reaches the open window however it
/// was started.
pub fn claim_window(route: &str) -> Option<WindowLock> {
    claim_window_in(&state_dir(), route)
}

fn claim_window_in(dir: &Path, route: &str) -> Option<WindowLock> {
    settle_claim(dir, route, try_window_lock(dir))
}

/// What trying the window lock found.
enum WindowLockTry {
    /// This process holds it: no window runs.
    Ours(std::fs::File),
    /// Another process holds it: a window runs.
    Taken,
    /// The lock could not be tried (a filesystem without locks, a lock
    /// file that cannot be opened): nothing is known about other windows.
    Unavailable(String),
}

fn try_window_lock(dir: &Path) -> WindowLockTry {
    let _ = std::fs::create_dir_all(dir);
    let f = match std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(WINDOW_LOCK)) {
        Ok(f) => f,
        Err(e) => return WindowLockTry::Unavailable(format!("could not open {WINDOW_LOCK}: {e}")),
    };
    match f.try_lock() {
        Ok(()) => WindowLockTry::Ours(f),
        Err(std::fs::TryLockError::WouldBlock) => WindowLockTry::Taken,
        Err(std::fs::TryLockError::Error(e)) => WindowLockTry::Unavailable(format!("could not lock {WINDOW_LOCK}: {e}")),
    }
}

/// The one decision on a window start, from what the lock found: hold the
/// window, hand the route to the one running, or, when locking itself
/// failed, open anyway and say so (a window that never opens is worse than
/// a second one).
fn settle_claim(dir: &Path, route: &str, found: WindowLockTry) -> Option<WindowLock> {
    match found {
        WindowLockTry::Ours(f) => {
            // A link left for a window that has gone is not this one's.
            let _ = std::fs::remove_file(dir.join(WINDOW_ROUTE_REQUEST));
            Some(WindowLock(Some(f)))
        }
        WindowLockTry::Taken => {
            let _ = hand_route_in(dir, route);
            None
        }
        WindowLockTry::Unavailable(why) => {
            log_in(dir, "window.log", &format!("one-window lock unavailable ({why}); this window opens without it"));
            Some(WindowLock(None))
        }
    }
}

/// The installer and the test scripts ask the tray to quit the whole app by
/// creating this.
pub const QUIT_REQUEST: &str = "quit.request";
/// The tray asks the Send window process to close by itself (so a send in
/// progress ends) by creating this.
pub const UI_CLOSE_REQUEST: &str = "ui-close.request";
/// The updater asks the tray to step aside before an update is installed:
/// close the window, stop the daemon it started, release its lock and
/// exit. On Windows the installer cannot replace files that are running.
pub const PREPARE_UPDATE: &str = "prepare-update.request";
/// Left by the updater before it hands over to the installer. On Windows
/// the installer starts the app again with the updater's own arguments
/// (`--check-update`), not the tray; that run sees this and starts the tray.
pub const RESTART_TRAY_MARKER: &str = "restart-tray.after-update";

/// Does the app update itself here? A .deb or .rpm defers to its package
/// manager and the app never rewrites files the package owns. On Linux only
/// an AppImage updates itself.
pub fn updates_apply_here() -> bool {
    !is_system_package() && (!cfg!(target_os = "linux") || is_appimage())
}

/// What identifies a process beyond its pid, which the OS reuses: its start
/// time, as the OS reports it. None where it cannot be read.
pub fn process_start_id(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        // Field 22 of /proc/PID/stat, counted after the parenthesised name.
        let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rest = &s[s.rfind(')')? + 1..];
        return rest.split_whitespace().nth(19).map(str::to_string);
    }
    #[cfg(target_os = "macos")]
    {
        let o = Command::new("ps").args(["-o", "lstart=", "-p", &pid.to_string()]).output().ok()?;
        let t = String::from_utf8_lossy(&o.stdout).trim().to_string();
        return (!t.is_empty()).then_some(t);
    }
    #[cfg(windows)]
    {
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-NonInteractive", "-Command", &format!("(Get-Process -Id {pid}).StartTime.ToFileTimeUtc()")]);
        no_window(&mut c);
        let o = c.output().ok()?;
        let t = String::from_utf8_lossy(&o.stdout).trim().to_string();
        return (!t.is_empty() && o.status.success()).then_some(t);
    }
    #[allow(unreachable_code)]
    None
}

/// The launcher that starts the tray: the AppImage file on an AppImage (its
/// mount moves on every run), else the app's main binary.
pub fn launcher() -> PathBuf {
    if is_appimage() {
        if let Some(p) = std::env::var_os("APPIMAGE") {
            return PathBuf::from(p);
        }
    }
    ui_exe()
}
/// Present while the window process waits on someone else (a code shown and
/// not yet entered, or a send in flight). The tray pulses its icon then.
pub const BUSY: &str = "busy";

/// Where the window or popover process `pid` leaves the panic that ended it
/// (its message and place), for the tray to say. Release builds abort on a
/// panic (`panic = "abort"`): the window goes at once, and without this note
/// the only trace is an OS crash report nobody sees. One note per process,
/// so the tray reads the one its own child left, never another's.
pub fn panic_note(pid: u32) -> PathBuf {
    state_file(&format!("window-panic-{pid}.txt"))
}

/// Read and remove the panic note process `pid` left ([`panic_note`]).
pub fn take_panic_note(pid: u32) -> Option<String> {
    let p = panic_note(pid);
    let noted = std::fs::read_to_string(&p).ok();
    let _ = std::fs::remove_file(&p);
    noted
}

/// Note every panic of this process in its [`panic_note`] before the
/// default hook runs (and, in release, the abort). Any thread: a read's
/// worker panicking ends the window as surely as the UI thread.
pub fn note_panics() {
    let default = std::panic::take_hook();
    let note = panic_note(std::process::id());
    std::panic::set_hook(Box::new(move |info| {
        let what = info.payload().downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| info.payload().downcast_ref::<String>().cloned()).unwrap_or_else(|| "a panic".into());
        let at = info.location().map(|l| format!(" at {}:{}", l.file(), l.line())).unwrap_or_default();
        let _ = write_atomic(&note, format!("{what}{at}").as_bytes());
        default(info);
    }));
}
/// The pid of the daemon this app started, so a restarted tray still stops
/// that daemon (and only that one) on Quit.
pub const OWNED_DAEMON: &str = "owned-daemon.json";

/// Where the icon is, in the words the first-close note uses.
pub fn icon_where() -> &'static str {
    if cfg!(target_os = "macos") {
        "in the menu bar"
    } else if cfg!(windows) {
        "in the notification area. If you don't see it, open the ^ arrow next to the clock"
    } else {
        "in the top bar"
    }
}

/// Append one line to a log file in the state dir (`tray.log`,
/// `updater.log`). Never given a link or a secret.
pub fn log_to(file: &str, line: &str) {
    log_in(&state_dir(), file, line);
}

fn log_in(dir: &Path, file: &str, line: &str) {
    use std::io::Write as _;
    let p = dir.join(file);
    if std::fs::metadata(&p).map(|m| m.len() > 512 * 1024).unwrap_or(false) {
        let _ = std::fs::rename(&p, p.with_extension("log.1"));
    }
    let _ = std::fs::create_dir_all(dir);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
        let _ = writeln!(f, "{} {line}", now_secs());
    }
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Is a process holding the tray lock? A second tray exits instead of
/// running beside the first.
pub fn tray_running() -> bool {
    let p = state_file("tray.lock");
    let _ = std::fs::create_dir_all(state_dir());
    match std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&p) {
        Ok(f) => match f.try_lock() {
            Ok(()) => {
                let _ = f.unlock();
                false
            }
            Err(_) => true,
        },
        Err(_) => false,
    }
}

/// Take the tray lock for the life of the process, or None if another tray
/// holds it.
pub fn take_tray_lock() -> Option<std::fs::File> {
    let _ = private_state_dir();
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(state_file("tray.lock")).ok()?;
    f.try_lock().ok()?;
    Some(f)
}

/// Is this an AppImage? The updater replaces only an AppImage on Linux. A
/// .deb or .rpm defers to its package manager and never has its files
/// rewritten.
pub fn is_appimage() -> bool {
    cfg!(target_os = "linux") && std::env::var_os("APPIMAGE").is_some()
}

/// Packaged by a system package manager (.deb or .rpm): installed under /usr.
pub fn is_system_package() -> bool {
    cfg!(target_os = "linux") && !is_appimage() && exe_dir().starts_with("/usr")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How a `--json` run is read: its answer, the CLI's failure envelope
    /// as a refusal with its message, output with no JSON as a mismatch,
    /// and a run killed at its limit as no answer: never one for another.
    #[test]
    fn a_json_reply_keeps_its_three_states_apart() {
        let v = serde_json::json!({"ok": true, "devices": []});
        assert_eq!(json_answer(&format!("warn: x\n{v}\n")), DaemonReply::Answered(v));
        let env = r#"{"ok":false,"verb":"grants","error":{"code":"denied","exit":4,"message":"not yours"}}"#;
        assert_eq!(json_answer(env), DaemonReply::Refused("not yours".into()));
        assert_eq!(json_answer(r#"{"ok":false,"err":"no link"}"#), DaemonReply::Refused("no link".into()));
        // ok:false with no words is an answer the caller reads (reach).
        let bare = serde_json::json!({"ok": false, "data": {"direct": false}});
        assert_eq!(json_answer(&bare.to_string()), DaemonReply::Answered(bare));
        assert_eq!(json_answer("error: unrecognized subcommand 'rules'"), DaemonReply::NoAnswer(NoAnswer::Mismatch));
        assert_eq!(json_answer(""), DaemonReply::NoAnswer(NoAnswer::Mismatch));
        assert_eq!(ran(None, String::new()), DaemonReply::NoAnswer(NoAnswer::TimedOut));
        assert_eq!(ran(Some(0), "done".into()), DaemonReply::Answered("done".to_string()));
        assert_eq!(ran(Some(4), "x".into()), DaemonReply::Refused(Exited { code: 4, out: "x".into() }));
        assert_eq!(Exited { code: 4, out: env.into() }.to_string(), "not yours");
        assert_eq!(Exited { code: 4, out: String::new() }.to_string(), "tunlion said no (exit 4)");
    }


    /// One window: a second start (a deep link from the tray, the launcher,
    /// a script) while one runs hands its link to the running window and
    /// starts nothing; the running one takes it (WINDOW_ROUTE_REQUEST). A
    /// start with no window running holds the window and drops a link left
    /// for one that has gone.
    ///
    /// The running window is another process, as it is in use
    /// ([`window_holder_process`]). Held in this process, its lock could
    /// outlive its drop: the lock belongs to the open file, and a child
    /// another test spawns between its fork and its exec holds a copy of it,
    /// so the start after "the window closed" once found it still taken.
    #[test]
    fn a_second_window_hands_its_link_to_the_running_one() {
        use std::io::BufRead as _;
        let d = std::env::temp_dir().join(format!("tl-one-window-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let req = d.join(WINDOW_ROUTE_REQUEST);
        write_atomic(&req, b"requests").unwrap();
        let mut holder = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::window_holder_process", "--nocapture", "--test-threads=1"])
            .env(WINDOW_HOLDER_ENV, &d)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the running window");
        let mut said = std::io::BufReader::new(holder.stdout.take().unwrap()).lines();
        assert!(
            said.any(|l| l.is_ok_and(|l| l.trim_end().ends_with("window-held"))),
            "the running window did not hold the window"
        );
        assert!(!req.exists(), "a link left for a window that has gone is not this one's");
        assert!(claim_window_in(&d, "device=studio").is_none(), "one running: no second window");
        assert_eq!(std::fs::read_to_string(&req).unwrap(), "device=studio", "the running window is asked to show the link");
        assert!(claim_window_in(&d, "").is_none());
        assert_eq!(std::fs::read_to_string(&req).unwrap(), "", "a plain start brings it to the front as it is");
        // The window closes: its process ends, and the lock with it.
        drop(holder.stdin.take());
        assert!(holder.wait().unwrap().success(), "the running window failed");
        let again = claim_window_in(&d, "device=nas").expect("the window closed: the next start is the window");
        assert!(!req.exists());
        drop(again);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Names the directory [`window_holder_process`] holds the window in.
    const WINDOW_HOLDER_ENV: &str = "TL_TEST_WINDOW_HOLDER_DIR";

    /// The running window for [`a_second_window_hands_its_link_to_the_running_one`],
    /// as its own process: holds the window in the directory the env names,
    /// says "window-held", and lets go when its stdin closes. Without the env (a
    /// plain test run) it does nothing.
    #[test]
    fn window_holder_process() {
        use std::io::Read as _;
        let Some(dir) = std::env::var_os(WINDOW_HOLDER_ENV) else { return };
        let held = claim_window_in(Path::new(&dir), "").expect("no other window runs here");
        // libtest may print the test's name on this line first.
        println!("window-held");
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
        drop(held);
    }

    /// Locking that fails (a filesystem without locks, a lock file that
    /// cannot be opened) is not a running window: this start becomes the
    /// window, hands nothing over and says why once in window.log. Only a
    /// lock held by another process hands the link over.
    #[test]
    fn a_window_whose_lock_fails_opens_and_says_so() {
        let d = std::env::temp_dir().join(format!("tl-no-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let req = d.join(WINDOW_ROUTE_REQUEST);
        let log = || std::fs::read_to_string(d.join("window.log")).unwrap_or_default();
        // Locking unsupported: the window opens without the lock.
        let unsupported = std::io::Error::new(std::io::ErrorKind::Unsupported, "no locks here");
        assert!(settle_claim(&d, "device=studio", WindowLockTry::Unavailable(unsupported.to_string())).is_some(), "no lock: this start is the window");
        assert!(!req.exists(), "nothing is handed to a window that may not exist");
        assert_eq!(log().lines().count(), 1, "said once: {}", log());
        assert!(log().contains("no locks here"), "{}", log());
        // A lock file that cannot be opened (its folder is a file): the same.
        let blocked = d.join("a-file");
        std::fs::write(&blocked, b"x").unwrap();
        assert!(matches!(try_window_lock(&blocked), WindowLockTry::Unavailable(_)));
        // Held elsewhere: the link is handed over and no window opens.
        assert!(settle_claim(&d, "device=nas", WindowLockTry::Taken).is_none());
        assert_eq!(std::fs::read_to_string(&req).unwrap(), "device=nas");
        assert_eq!(log().lines().count(), 1, "a running window is not a lock failure");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn state_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("tl-owner-only-{}", std::process::id()));
        let f = d.join("x.request");
        write_atomic(&f, b"x").unwrap();
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&d);
    }
    use serde_json::json;

    #[test]
    fn the_tray_helper_app_finds_the_main_bundle_binaries() {
        let main = Path::new("/Applications/tunlion.app/Contents/MacOS");
        let tray = helper_tray_exe(main).unwrap();
        assert_eq!(tray, Path::new("/Applications/tunlion.app/Contents/Helpers/tunlion-tray.app/Contents/MacOS/tunlion-tray"));
        // From the helper's own directory back to the main one.
        assert_eq!(main_dir_from_helper(tray.parent().unwrap()).as_deref(), Some(main));
        // Any other directory is left alone.
        assert_eq!(main_dir_from_helper(main), None);
        assert_eq!(main_dir_from_helper(Path::new("/usr/bin")), None);
        assert_eq!(main_dir_from_helper(Path::new("/x/Contents/Other/y.app/Contents/MacOS")), None);
    }

    /// The window must carry the main app's identity (one Dock tile,
    /// "tunlion"), so the popover binary runs from the main bundle's
    /// Contents/MacOS even when the tray, in its helper app, starts it.
    #[test]
    fn the_window_runs_from_the_main_bundle_not_the_tray_helper() {
        let helper = Path::new("/Applications/tunlion.app/Contents/Helpers/tunlion-tray.app/Contents/MacOS");
        assert_eq!(popover_exe_for(helper), Path::new("/Applications/tunlion.app/Contents/MacOS/tunlion-popover"));
        let main = Path::new("/Applications/tunlion.app/Contents/MacOS");
        assert_eq!(popover_exe_for(main), main.join("tunlion-popover"));
        // Outside a macOS bundle it is beside the caller.
        assert_eq!(popover_exe_for(Path::new("/usr/bin")), Path::new("/usr/bin").join(exe_name("tunlion-popover")));
    }

    /// The packaging that gives the window that identity: the main app is
    /// an LSUIElement bundle (no Dock tile until a window asks for one), the
    /// popover ships in its Contents/MacOS, and the tray's helper holds the
    /// tray only.
    #[test]
    fn the_macos_bundle_ships_the_popover_in_the_main_app() {
        let conf: serde_json::Value = serde_json::from_str(include_str!("../../src-tauri/tauri.macos.conf.json")).unwrap();
        let bins: Vec<&str> = conf["bundle"]["externalBin"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert!(bins.contains(&"binaries/tunlion-popover"), "macOS externalBin: {bins:?}");
        assert!(!bins.contains(&"binaries/tunlion-tray"), "the tray is the helper's, never Contents/MacOS: {bins:?}");
        let plist = include_str!("../../src-tauri/Info.plist");
        let compact: String = plist.split_whitespace().collect();
        assert!(compact.contains("<key>LSUIElement</key><true/>"), "the main app's Info.plist: {plist}");
        let stage = include_str!("../../scripts/stage.sh");
        assert!(!stage.contains("Contents/MacOS/tunlion-popover"), "stage.sh puts no popover in the tray helper");
    }

    #[test]
    fn only_a_window_shows_in_the_dock() {
        assert!(shows_in_dock(Role::Window));
        assert!(shows_in_dock(Role::Send));
        assert!(!shows_in_dock(Role::Popover));
        assert!(!shows_in_dock(Role::Updater));
        assert!(!shows_in_dock(Role::Tray));
    }

    #[test]
    fn status_reads_both_shapes_and_the_daemon_record() {
        let v = json!({"ok": true, "running": true, "responding": true, "pid": 42,
            "daemon": {"api_version": 1, "installed_version": null, "pid": 42, "sha": "abc", "stale_binary": false, "supervised": null, "version": "0.9.4"}});
        let s = parse_status(&v);
        assert!(s.up());
        assert_eq!(s.pid, Some(42));
        assert_eq!(s.outdated(), None);
        let wrapped = json!({"data": {"running": true, "responding": false}});
        assert!(!parse_status(&wrapped).up());
    }

    #[test]
    fn an_old_or_replaced_daemon_is_named_plainly() {
        let mut s = DaemonStatus { running: true, responding: true, pid: Some(1), health: Some("serving".into()), info: None };
        assert!(s.outdated().unwrap().contains("older"));
        s.info = Some(api_types::DaemonInfo {
            api_version: API_VERSION,
            installed_version: Some("0.9.5".into()),
            pid: 1,
            sha: "x".into(),
            stale_binary: true,
            supervised: None,
            version: "0.9.4".into(),
        });
        assert!(s.outdated().unwrap().contains("needs a restart"));
    }
}
