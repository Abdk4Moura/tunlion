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

pub mod answer;
pub mod grants;
pub mod length;
pub mod which_cli;

/// The binaries ship side by side in one directory, on every platform:
/// - Windows: the install dir;
/// - macOS: `tunlion.app/Contents/MacOS` (only the tray runs from its own
///   helper app, see [`TRAY_HELPER`]);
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

/// The popover (`tunlion-popover`, Slint): beside the running tray's own
/// binary. On macOS that is inside the tray's helper app
/// (`Helpers/tunlion-tray.app/Contents/MacOS`), so the popover runs under
/// the helper's LSUIElement identity, never the main app's.
pub fn popover_exe() -> PathBuf {
    let own = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    own.join(exe_name("tunlion-popover"))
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

/// Run `tunlion ARGS`, wait at most `limit`, and return its exit code and
/// stdout. A command that overruns is killed: a hung CLI must never hang the
/// tray.
pub fn run_cli(args: &[&str], limit: Duration) -> Option<(i32, String)> {
    run_cmd(cli_command(args), limit)
}

/// [`run_cli`] with a given binary (`--version` of a candidate).
pub fn run_exe(exe: &Path, args: &[&str], limit: Duration) -> Option<(i32, String)> {
    run_cmd(command_with(exe, args), limit)
}

fn run_cmd(mut cmd: Command, limit: Duration) -> Option<(i32, String)> {
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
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

/// Like [`run_cli`], with what it said on stderr after its stdout: the
/// CLI's human replies (`requests approve`: what was granted, until when, or
/// that the device already held it) go to stderr.
pub fn run_cli_said(args: &[&str], limit: Duration) -> Option<(i32, String)> {
    let mut child = cli_command(args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().ok()?;
    let read = |mut r: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = r.read_to_string(&mut s);
            s
        })
    };
    let out = read(Box::new(child.stdout.take()?));
    let err = read(Box::new(child.stderr.take()?));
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
    let mut said = out.join().unwrap_or_default();
    said.push_str(&err.join().unwrap_or_default());
    Some((code, said))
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
        info: d.get("daemon").and_then(|x| serde_json::from_value(x.clone()).ok()),
    }
}

pub fn daemon_status() -> Option<DaemonStatus> {
    let st = run_json(&["status", "--json"], Duration::from_secs(8)).map(|v| parse_status(&v));
    if st.is_none() && which_cli::chosen().is_some() {
        // The daemon's binary did not answer (removed, replaced by
        // something else): back to the sidecar, which the next decision
        // starts from.
        which_cli::set_chosen(None);
        return run_json(&["status", "--json"], Duration::from_secs(8)).map(|v| parse_status(&v));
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
    /// "Open tunlion in the browser". None means the platform default
    /// (see `browser_mode`).
    #[serde(default)]
    pub open_in_browser: Option<bool>,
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

/// Open tunlion in the browser instead of the app's native window? OFF by
/// default (the owner's Q1, 2026-12-04): the native window (Slint, 8 to 26
/// MB) takes the place of the dashboard wherever it runs, and the browser
/// stays for headless machines and the screens the window lacks.
pub const BROWSER_MODE_DEFAULT: bool = false;

pub fn browser_mode() -> bool {
    prefs().open_in_browser.unwrap_or(BROWSER_MODE_DEFAULT)
}

/// The window process asks the tray to open the dashboard in the browser by
/// writing this file. Its content is the screen to open (may be empty). The
/// tray owns the dashboard child for the browser.
pub const OPEN_BROWSER_REQUEST: &str = "open-browser.request";

/// `url` (`http://127.0.0.1:P/#k=SECRET`) with a screen in front of the
/// secret (`#asks&k=SECRET`).
pub fn url_with_route(url: &str, route: &str) -> Option<String> {
    let (base, secret) = url.split_once("#k=")?;
    Some(if route.is_empty() { format!("{base}#k={secret}") } else { format!("{base}#{route}&k={secret}") })
}

/// A running `tunlion dashboard --json`. It ends with its owner, by four
/// mechanisms:
/// - Drop kills it.
/// - Its stdin is a pipe held here. With the CLI change that makes
///   `dashboard --json` exit on stdin EOF, any death of the owner ends it,
///   on every OS.
/// - On Linux, PR_SET_PDEATHSIG sends it SIGTERM when the owner dies.
/// - On Windows, a kill-on-close Job Object ends it with the owner.
pub struct DashChild {
    pub child: std::process::Child,
    _stdin: Option<std::process::ChildStdin>,
}

impl Drop for DashChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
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

/// Start `tunlion dashboard --json` and read its one line. The one-time
/// secret arrives only on this pipe. A failure message never carries the
/// child's output.
///
/// Call it from a thread that lives as long as the child should: on Linux
/// the death signal follows the spawning THREAD.
pub fn start_dashboard() -> Result<(DashChild, api_types::DashboardLine), String> {
    use std::io::{BufRead, BufReader, Read as _};
    let mut cmd = cli_command(&["dashboard", "--json"]);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(target_os = "linux")]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|e| format!("could not start tunlion: {e}"))?;
    #[cfg(windows)]
    die_with_us(&child);
    let stdin = child.stdin.take();
    let out = child.stdout.take().ok_or("no stdout")?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut r = BufReader::new(out);
        let mut line = String::new();
        let _ = r.read_line(&mut line);
        let _ = tx.send(line);
        // Keep draining so the child never blocks on a full pipe.
        let mut sink = [0u8; 4096];
        while matches!(r.read(&mut sink), Ok(n) if n > 0) {}
    });
    let line = rx.recv_timeout(Duration::from_secs(10)).unwrap_or_default();
    match serde_json::from_str::<api_types::DashboardLine>(line.trim()) {
        Ok(d) if d.url.starts_with("http://127.0.0.1:") && d.url.contains("#k=") => Ok((DashChild { child, _stdin: stdin }, d)),
        _ => {
            let exited = child.try_wait().ok().flatten().is_some();
            let _ = child.kill();
            let _ = child.wait();
            Err(if exited {
                "tunlion is not set up on this device yet. Run `tunlion init`, or join with a code.".into()
            } else {
                "tunlion did not start its local page.".into()
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Browser mode: the one-time link never goes in an argv.

/// How long a redirect file may live if the browser never reads it.
pub const REDIRECT_TTL: Duration = Duration::from_secs(30);

/// Where redirect files live: an owner-only (0700) directory under the
/// user's runtime dir (XDG_RUNTIME_DIR on Linux), else the user's cache dir.
/// On Windows it is under %LOCALAPPDATA%, with an owner-only ACL.
pub fn redirect_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("TUNLION_DESKTOP_REDIRECT_DIR") {
        return PathBuf::from(p);
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or(home).join("tunlion-desktop")
    } else if cfg!(target_os = "macos") {
        home.join("Library").join("Caches").join("tunlion-desktop")
    } else {
        match std::env::var_os("XDG_RUNTIME_DIR") {
            Some(r) => PathBuf::from(r).join("tunlion-desktop"),
            None => std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".cache")).join("tunlion-desktop"),
        }
    };
    base.join("open")
}

/// Windows: leave only the current user on `p`'s ACL (no inherited entries).
#[cfg(windows)]
fn owner_only_acl(p: &Path) -> std::io::Result<()> {
    let user = std::env::var("USERNAME").map_err(|_| std::io::Error::other("no USERNAME"))?;
    let mut c = Command::new("icacls");
    c.arg(p).args(["/inheritance:r", "/grant:r", &format!("{user}:F")]);
    no_window(&mut c);
    let ok = c.stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
    if ok { Ok(()) } else { Err(std::io::Error::other("icacls refused")) }
}

/// Write the redirect file with the CLI's page (api_types::redirect_page),
/// the way the CLI's `fs_at::write_private_link` does: 0600 in a 0700
/// directory (owner-only ACL on Windows). Its name carries no secret.
pub fn write_redirect(url: &str) -> std::io::Result<PathBuf> {
    let dir = redirect_dir();
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        // As the CLI does: the directory must be a real directory of this
        // user (never a symlink, never someone else's), tightened to 0700.
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let m = std::fs::symlink_metadata(&dir)?;
        if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is not a directory of this user", dir.display()),
            ));
        }
        if m.mode() & 0o077 != 0 {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(windows)]
    owner_only_acl(&dir)?;
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let path = dir.join(format!("open-{}-{nanos}.html", std::process::id()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&path)?;
    // On Windows the ACL is tightened before a byte of the link is written.
    #[cfg(windows)]
    if let Err(e) = owner_only_acl(&path) {
        drop(f);
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    use std::io::Write as _;
    f.write_all(api_types::redirect_page(url).as_bytes())?;
    Ok(path)
}

/// The opener's program and arguments for `path`. Only the file path goes
/// to the opener, never the link. Kept apart so a test can check exactly
/// that.
pub fn opener_argv(path: &Path) -> (String, Vec<String>) {
    let prog = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
    (prog.to_string(), vec![path.display().to_string()])
}

/// Hand a file to the OS opener: ShellExecute on Windows (no child
/// process), `open` on macOS, `xdg-open` elsewhere. TUNLION_DESKTOP_NO_OPEN
/// skips it (the weight harness).
pub fn open_path(path: &Path) -> bool {
    if std::env::var_os("TUNLION_DESKTOP_NO_OPEN").is_some() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<u16>>();
        let (verb, target) = (wide(std::ffi::OsStr::new("open")), wide(path.as_os_str()));
        // SW_SHOWNORMAL = 1. ShellExecuteW returns a value > 32 on success.
        let r = unsafe {
            windows_sys::Win32::UI::Shell::ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            )
        };
        return r as isize > 32;
    }
    #[cfg(not(windows))]
    {
        let (prog, args) = opener_argv(path);
        Command::new(prog)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|mut c| {
                // Reap it in the background; the browser outlives it.
                std::thread::spawn(move || {
                    let _ = c.wait();
                });
                true
            })
            .unwrap_or(false)
    }
}

/// How browser mode hands the one-time link to the browser, per OS. This
/// mirrors the CLI's `tunlion dashboard`.
/// - Linux: the 127.0.0.1 URL goes straight to `xdg-open`. Its argv holds
///   the link for a moment, but the dashboard listener refuses connections
///   from any other uid, so no other user can redeem it. This also works
///   for Snap and Flatpak browsers, which cannot read a file in the runtime
///   or cache dir.
/// - macOS and Windows: an owner-only redirect file, opened by its path, so
///   the link is never in an argv.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handoff {
    DirectUrl,
    RedirectFile,
}

pub const fn handoff() -> Handoff {
    if cfg!(target_os = "linux") { Handoff::DirectUrl } else { Handoff::RedirectFile }
}

/// Can the dashboard tell which local user a connection comes from? On
/// Linux it reads /proc/net/tcp to find the peer's uid. Where that cannot be
/// read (a hardened /proc, a container), the direct-URL handoff would not
/// be protected, so the app shows the dashboard in its own window instead.
pub fn peer_uid_check_available() -> bool {
    if cfg!(target_os = "linux") {
        std::fs::read_to_string("/proc/net/tcp").is_ok_and(|s| s.lines().count() >= 1)
    } else {
        true
    }
}

/// What happened to a browser-mode open.
#[derive(Debug, PartialEq, Eq)]
pub enum Opened {
    /// Handed to the browser; the redirect file to sweep, if one was used.
    Browser(Option<PathBuf>),
    /// It is not safe to hand the link over here: use the app's window.
    UseWindow,
    Failed,
}

/// Open the dashboard link `url` in the default browser, the per-OS way.
pub fn open_in_browser(url: &str) -> Opened {
    match handoff() {
        Handoff::DirectUrl => {
            if !peer_uid_check_available() {
                return Opened::UseWindow;
            }
            if open_direct(url) { Opened::Browser(None) } else { Opened::Failed }
        }
        Handoff::RedirectFile => {
            let Ok(p) = write_redirect(url) else { return Opened::Failed };
            if open_path(&p) {
                Opened::Browser(Some(p))
            } else {
                let _ = std::fs::remove_file(&p);
                Opened::Failed
            }
        }
    }
}

/// Linux: `xdg-open URL`. Never logged.
fn open_direct(url: &str) -> bool {
    if std::env::var_os("TUNLION_DESKTOP_NO_OPEN").is_some() {
        return true;
    }
    Command::new("xdg-open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|mut c| {
            std::thread::spawn(move || {
                let _ = c.wait();
            });
            true
        })
        .unwrap_or(false)
}

/// Delete redirect files the browser has read (access time past the write,
/// where the filesystem records it) or that are older than `ttl`. `all`
/// deletes every one (Quit).
pub fn sweep_redirects(ttl: Duration, all: bool) -> usize {
    let Ok(rd) = std::fs::read_dir(redirect_dir()) else { return 0 };
    let mut n = 0;
    for e in rd.flatten() {
        let p = e.path();
        if !p.file_name().and_then(|s| s.to_str()).is_some_and(|s| s.starts_with("open-") && s.ends_with(".html")) {
            continue;
        }
        let Ok(m) = e.metadata() else { continue };
        let written = m.modified().ok();
        let read = matches!((m.accessed().ok(), written), (Some(a), Some(w)) if a > w);
        let old = written.and_then(|w| w.elapsed().ok()).is_some_and(|age| age > ttl);
        if all || read || old {
            if std::fs::remove_file(&p).is_ok() {
                n += 1;
            }
        }
    }
    n
}

pub fn prefs() -> Prefs {
    read_json(&state_file("prefs.json")).unwrap_or_default()
}

pub fn save_prefs(p: &Prefs) {
    let _ = write_json(&state_file("prefs.json"), p);
}

/// The popover asks the tray to open something by writing this file, one
/// line: `window ROUTE` (the dashboard on a screen, in the browser or the
/// app's window as the person chose), `send` or `code`. Never a link or a
/// secret: the tray owns the dashboard child.
pub const OPEN_VIEW_REQUEST: &str = "open-view.request";

/// The native window asks the tray to start tunlion (its "Start tunlion"
/// banner) by creating this.
pub const START_REQUEST: &str = "start.request";
/// The native window changes one of the tray's settings by writing this,
/// one line: `login on|off` or `window on|off` (open tunlion in this window
/// rather than the browser). The tray applies it.
pub const TRAY_SET_REQUEST: &str = "tray-set.request";

/// The window process asks the tray to quit the whole app by creating this.
pub const QUIT_REQUEST: &str = "quit.request";
/// The tray asks the window process to close by itself (so its dashboard
/// child and session end through Drop) by creating this.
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
    use std::io::Write as _;
    let p = state_file(file);
    if std::fs::metadata(&p).map(|m| m.len() > 512 * 1024).unwrap_or(false) {
        let _ = std::fs::rename(&p, p.with_extension("log.1"));
    }
    let _ = std::fs::create_dir_all(state_dir());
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

    #[test]
    fn the_redirect_file_is_owner_only_and_the_opener_never_sees_the_secret() {
        let dir = std::env::temp_dir().join(format!("tl-redirect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // SAFETY: tests in this module that touch this variable run here only.
        unsafe { std::env::set_var("TUNLION_DESKTOP_REDIRECT_DIR", &dir) };
        let secret = "ab".repeat(32);
        let url = format!("http://127.0.0.1:4242/#asks&k={secret}");
        let p = write_redirect(&url).unwrap();
        assert!(!p.display().to_string().contains(&secret), "the file name has no secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        }
        let (_, args) = opener_argv(&p);
        assert!(args.iter().all(|a| !a.contains(&secret) && !a.contains("k=")), "argv: {args:?}");
        assert_eq!(args, vec![p.display().to_string()]);
        // Unread and young: kept.
        assert_eq!(sweep_redirects(Duration::from_secs(3600), false), 0);
        assert!(p.exists());
        // The browser reads it (that is the redemption the app can see):
        // deleted on the next sweep.
        let body = std::fs::read_to_string(&p).unwrap();
        assert_eq!(body, api_types::redirect_page(&url), "the CLI's page, as is");
        assert!(body.contains(&url.replace('&', "&amp;")), "the page carries the link");
        assert_eq!(sweep_redirects(Duration::from_secs(3600), false), 1);
        assert!(!p.exists());
        // Never read: deleted once past the TTL.
        let q = write_redirect(&url).unwrap();
        assert_eq!(sweep_redirects(Duration::from_secs(0), false), 1);
        assert!(!q.exists());
        // Quit deletes every one.
        let r = write_redirect(&url).unwrap();
        assert_eq!(sweep_redirects(Duration::from_secs(3600), true), 1);
        assert!(!r.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_native_window_is_the_default() {
        // Off for Linux, Windows and macOS alike, and a fresh profile follows it.
        assert!(!BROWSER_MODE_DEFAULT);
        assert!(!Prefs::default().open_in_browser.unwrap_or(BROWSER_MODE_DEFAULT));
    }

    #[test]
    fn the_browser_handoff_is_pinned_per_os() {
        #[cfg(target_os = "linux")]
        assert_eq!(handoff(), Handoff::DirectUrl);
        #[cfg(any(target_os = "macos", windows))]
        assert_eq!(handoff(), Handoff::RedirectFile);
    }

    #[test]
    fn the_redirect_page_cannot_be_broken_out_of() {
        let h = api_types::redirect_page("http://127.0.0.1:1/#k=0\"><script>x</script>");
        assert!(!h.contains("<script>x"));
        assert_eq!(h.matches("<script>").count(), 1);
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
