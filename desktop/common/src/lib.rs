//! What the tray process and the window process share:
//! - where the bundled binaries and the state files are;
//! - how `tunlion` is run (always as a child process, never linked);
//! - the small files the two processes use to talk to each other.
//!
//! The two processes are:
//! - `tunlion-tray`, the idle process: tray icon, native menu and daemon
//!   lifecycle. It starts at login.
//! - `tunlion-desktop`, the Tauri process. It runs only while a window is open
//!   (the popover, the main window, Send or Make a code) and exits when the
//!   window closes.

use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The wire types of the dashboard API and the CLI's JSON lines. This is the
/// same file the CLI compiles, so neither side can drift from the other.
#[allow(dead_code, unused_imports)]
#[path = "../../../cli/src/api_types.rs"]
pub mod api_types;

pub use api_types::API_VERSION;

/// The binaries ship side by side in one directory, on every platform:
/// - Windows: the install dir;
/// - macOS: `tunlion.app/Contents/MacOS`;
/// - .deb and .rpm: `/usr/bin`;
/// - AppImage: its `usr/bin`.
pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn exe_name(base: &str) -> String {
    if cfg!(windows) { format!("{base}.exe") } else { base.to_string() }
}

/// The bundled `tunlion`. `TUNLION_DESKTOP_CLI` overrides it, for development
/// and for the weight measurements.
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

/// The tray process.
pub fn tray_exe() -> PathBuf {
    exe_dir().join(exe_name("tunlion-tray"))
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
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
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
pub fn cli_command(args: &[&str]) -> Command {
    let mut c = Command::new(cli_exe());
    c.args(args)
        .env("TUNLION_NONINTERACTIVE", "1")
        .env("TUNLION_COLOR", "never")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null());
    no_window(&mut c);
    c
}

/// Keep a console from flashing up for every child on Windows.
pub fn no_window(c: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    let _ = c;
}

/// Run `tunlion ARGS`, wait at most `limit`, and return its exit code and
/// stdout. A command that overruns is killed: a hung CLI must never hang the
/// tray.
pub fn run_cli(args: &[&str], limit: Duration) -> Option<(i32, String)> {
    let mut child = cli_command(args).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let mut out = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let start = Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(-1),
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(15)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    Some((code, reader.join().unwrap_or_default()))
}

/// The last JSON object `tunlion ARGS --json` printed on stdout. That is its
/// answer, even on failure.
pub fn run_json(args: &[&str], limit: Duration) -> Option<serde_json::Value> {
    let (_, out) = run_cli(args, limit)?;
    // Some verbs print one indented document, others NDJSON lines: try the
    // whole output first, then the last line that parses.
    serde_json::from_str::<serde_json::Value>(out.trim())
        .ok()
        .or_else(|| out.lines().rev().find_map(|l| serde_json::from_str::<serde_json::Value>(l.trim()).ok()))
}

/// What `tunlion status --json` says about the daemon.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DaemonStatus {
    pub running: bool,
    pub responding: bool,
    pub pid: Option<u32>,
    /// From #850: the build the running daemon reports. None from an older
    /// daemon that does not report one.
    pub info: Option<api_types::DaemonInfo>,
}

impl DaemonStatus {
    /// Usable: running and answering. This is the only test the app uses.
    pub fn up(&self) -> bool {
        self.running && self.responding
    }

    /// Why the attached daemon should be restarted on the bundled binary,
    /// in one plain line, or None when it is current.
    pub fn outdated(&self) -> Option<String> {
        match &self.info {
            None if self.up() => Some("The tunlion running now is older than this app.".into()),
            None => None,
            Some(i) if i.api_version < API_VERSION => {
                Some(format!("The tunlion running now ({}) is older than this app.", i.version))
            }
            Some(i) if i.stale_binary => Some(format!(
                "The tunlion running now ({}) was updated on disk and needs a restart.",
                i.version
            )),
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
        info: d.get("daemon").and_then(|x| serde_json::from_value(x.clone()).ok()),
    }
}

pub fn daemon_status() -> Option<DaemonStatus> {
    run_json(&["status", "--json"], Duration::from_secs(8)).map(|v| parse_status(&v))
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
}

pub fn prefs() -> Prefs {
    read_json(&state_file("prefs.json")).unwrap_or_default()
}

pub fn save_prefs(p: &Prefs) {
    let _ = write_json(&state_file("prefs.json"), p);
}

/// The window process asks the tray to quit the whole app by creating this.
pub const QUIT_REQUEST: &str = "quit.request";
/// The window process asks the tray to restart itself after an update.
pub const RESTART_REQUEST: &str = "restart.request";
/// Present while the window process waits on someone else (a code shown and
/// not yet entered, or a send in flight). The tray pulses its icon then.
pub const BUSY: &str = "busy";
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
    let _ = std::fs::create_dir_all(state_dir());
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
    use serde_json::json;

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
        let mut s = DaemonStatus { running: true, responding: true, pid: Some(1), info: None };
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
