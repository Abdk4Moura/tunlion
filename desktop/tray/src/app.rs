//! The tray's core, shared by every platform backend:
//! - attach to the daemon or start one;
//! - poll the CLI;
//! - run menu commands;
//! - stop only the daemon it started, on Quit.

use crate::model::{Cmd, Ctx, Dev, Item, PathState, Snapshot, View};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tunlion_desktop_common as common;
use tunlion_desktop_common::{DaemonStatus, Shared};

/// How often the CLI is asked, while the app runs (never when it does not).
pub const POLL: Duration = Duration::from_secs(5);
/// Devices change slowly; ask for them less often.
const DEVICES_EVERY: u32 = 3;

pub fn log(line: &str) {
    use std::io::Write;
    let p = common::state_file("tray.log");
    if std::fs::metadata(&p).map(|m| m.len() > 512 * 1024).unwrap_or(false) {
        let _ = std::fs::rename(&p, p.with_extension("log.1"));
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
        let _ = writeln!(f, "{} {line}", common::now_secs());
    }
}

/// One poll of the CLI: `status --json`, `requests --json`, and now and then
/// `devices --json` and `id --json`. Each is its own short-lived process.
pub struct Poller {
    n: u32,
    devices: Vec<Dev>,
    me: Option<String>,
}

impl Poller {
    pub fn new() -> Self {
        Poller { n: 0, devices: Vec::new(), me: None }
    }

    pub fn poll(&mut self) -> Snapshot {
        let t = Duration::from_secs(8);
        let status = common::daemon_status();
        let requests = common::run_json(&["requests", "--json"], t).and_then(|v| serde_json::from_value(v).ok());
        let up = status.as_ref().is_some_and(DaemonStatus::up);
        if self.n % DEVICES_EVERY == 0 || (up && self.devices.is_empty()) {
            if let Some(v) = common::run_json(&["devices", "--json"], t) {
                self.devices = parse_devices(&v);
            }
        }
        if self.me.is_none() || self.n % 60 == 0 {
            // This device's display name: the `name` setting, read (not
            // changed) by `set name --json` when stdin is not a terminal.
            if let Some(v) = common::run_json(&["set", "name", "--json"], t) {
                self.me = v.get("value").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(str::to_string).or(self.me.take());
            }
        }
        self.n += 1;
        Snapshot { status, requests, devices: self.devices.clone(), me: self.me.clone(), now: common::now_secs() }
    }
}

pub fn parse_devices(v: &serde_json::Value) -> Vec<Dev> {
    let d = v.get("data").unwrap_or(v);
    let mut out: Vec<Dev> = d
        .get("devices")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter(|x| x.get("state").and_then(|s| s.as_str()).is_none_or(|s| s == "active"))
                .filter_map(|x| {
                    Some(Dev {
                        name: x.get("name")?.as_str()?.to_string(),
                        online: x.get("online").and_then(|o| o.as_bool()).unwrap_or(false),
                        route: x.get("route").and_then(|r| r.as_str()).map(str::to_string),
                        last_seen: x.get("lastSeen").and_then(|t| t.as_u64()),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    // Online first, then most recently seen.
    out.sort_by(|a, b| b.online.cmp(&a.online).then(b.last_seen.cmp(&a.last_seen)));
    out.truncate(12);
    out
}

/// The daemon this app started: its child handle and its pid. Quit stops it
/// only if `status --json` still names that pid.
struct Owned {
    child: Option<Child>,
    pid: u32,
}

pub struct Core {
    pub snap: Snapshot,
    owned: Option<Owned>,
    starting_since: Option<Instant>,
    ui: Vec<Child>,
    pub no_tray: bool,
    pub reduced_motion: bool,
    pub frame: u64,
    pub knock_left: u32,
    last_asks: usize,
    pub path: PathState,
    pub autostart: Option<bool>,
    /// Asks a notification was already shown for (no-icon mode).
    notified: Vec<u64>,
    poll_now: mpsc::Sender<()>,
}

impl Core {
    pub fn new(poll_now: mpsc::Sender<()>) -> Self {
        let mut c = Core {
            snap: Snapshot::default(),
            owned: None,
            starting_since: None,
            ui: Vec::new(),
            no_tray: false,
            reduced_motion: crate::platform::reduced_motion(),
            frame: 0,
            knock_left: 0,
            last_asks: 0,
            path: crate::cmdline::state(),
            autostart: None,
            notified: Vec::new(),
            poll_now,
        };
        c.autostart = crate::autostart::init();
        c.adopt_or_start();
        c
    }

    pub fn mode(&self) -> &'static str {
        let up = self.snap.status.as_ref().is_some_and(DaemonStatus::up);
        if self.owned.is_some() {
            "app"
        } else if up {
            "cli"
        } else {
            "stopped"
        }
    }

    /// At start:
    /// - a daemon already running is attached, and left running on Quit;
    /// - a daemon this app started before a restart is adopted again by pid;
    /// - otherwise the bundled `tunlion up` is started.
    fn adopt_or_start(&mut self) {
        let st = common::daemon_status();
        let recorded: Option<u32> = common::read_json::<serde_json::Value>(&common::state_file(common::OWNED_DAEMON))
            .and_then(|v| v.get("pid").and_then(|p| p.as_u64()))
            .map(|p| p as u32);
        match st {
            Some(s) if s.up() || s.running => {
                if recorded.is_some() && recorded == s.pid {
                    log(&format!("adopted the daemon this app started, pid {}", s.pid.unwrap_or(0)));
                    self.owned = Some(Owned { child: None, pid: s.pid.unwrap_or(0) });
                } else {
                    log("attached to a running tunlion; it keeps running on Quit");
                    let _ = std::fs::remove_file(common::state_file(common::OWNED_DAEMON));
                }
                self.snap.status = Some(s);
            }
            _ => {
                let _ = std::fs::remove_file(common::state_file(common::OWNED_DAEMON));
                self.start_daemon();
            }
        }
    }

    /// Start the bundled `tunlion up` as this user, with the inherited HOME,
    /// never elevated. If another daemon wins the race, `up` exits on the
    /// instance lock and the next poll attaches to that one: two daemons
    /// never run.
    pub fn start_daemon(&mut self) {
        if self.owned.is_some() {
            return;
        }
        let logf = std::fs::OpenOptions::new().create(true).append(true).open(common::state_file("daemon.log"));
        let mut cmd = common::cli_command(&["up"]);
        match logf {
            Ok(f) => {
                let f2 = f.try_clone().ok();
                cmd.stdout(Stdio::from(f));
                if let Some(f2) = f2 {
                    cmd.stderr(Stdio::from(f2));
                }
            }
            Err(_) => {
                cmd.stdout(Stdio::null()).stderr(Stdio::null());
            }
        }
        match cmd.spawn() {
            Ok(child) => {
                let pid = child.id();
                log(&format!("started tunlion up, pid {pid}"));
                let _ = common::write_json(&common::state_file(common::OWNED_DAEMON), &serde_json::json!({ "pid": pid }));
                self.owned = Some(Owned { child: Some(child), pid });
                self.starting_since = Some(Instant::now());
            }
            Err(e) => log(&format!("could not start tunlion up: {e}")),
        }
        let _ = self.poll_now.send(());
    }

    /// Stop the daemon this app started, if it is still that daemon. Called
    /// on Quit; an attached daemon is never touched.
    fn stop_owned(&mut self) {
        let Some(mut o) = self.owned.take() else { return };
        // Ours if it is still our unreaped child (a child's pid cannot be
        // reused while we hold it), or, for a daemon adopted after a restart,
        // if `status --json` still names the recorded pid.
        let child_alive = o.child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None)));
        let named = common::daemon_status().and_then(|s| s.pid) == Some(o.pid);
        let still_ours = child_alive || (o.child.is_none() && named);
        if still_ours {
            log(&format!("stopping the daemon this app started, pid {}", o.pid));
            let down = common::run_cli(&["down", "--yes"], Duration::from_secs(20));
            if !matches!(down, Some((0, _))) {
                log("`tunlion down` did not answer; signalling the daemon directly");
                terminate(o.pid);
            }
        } else {
            log("the daemon is no longer the one this app started; leaving it");
        }
        if let Some(c) = o.child.as_mut() {
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = c.try_wait() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if still_ours && c.try_wait().ok().flatten().is_none() {
                let _ = c.kill();
            }
            let _ = c.wait();
        }
        let _ = std::fs::remove_file(common::state_file(common::OWNED_DAEMON));
    }

    /// A new poll arrived.
    pub fn apply(&mut self, snap: Snapshot) {
        // Our child exited (for example `up` lost the race to another
        // daemon, or failed to start). Forget it; if a daemon is up it is
        // someone else's and gets attached.
        if let Some(o) = self.owned.as_mut() {
            if let Some(c) = o.child.as_mut() {
                let other = snap.status.as_ref().and_then(|s| s.pid).filter(|p| *p != o.pid && snap.status.as_ref().is_some_and(|s| s.running));
                if let Ok(Some(st)) = c.try_wait() {
                    log(&format!("tunlion up exited: {st}"));
                    self.owned = None;
                    let _ = std::fs::remove_file(common::state_file(common::OWNED_DAEMON));
                } else if let Some(pid) = other {
                    // Another daemon won the start race. Our `up` then only
                    // follows that daemon's log and is not a daemon itself:
                    // stop it and attach to the winner.
                    log(&format!("another daemon (pid {pid}) is running; attaching to it"));
                    let _ = c.kill();
                    let _ = c.wait();
                    self.owned = None;
                    let _ = std::fs::remove_file(common::state_file(common::OWNED_DAEMON));
                }
            } else if snap.status.as_ref().is_some_and(|s| s.pid != Some(o.pid) && s.running) {
                self.owned = None;
            }
        }
        if snap.status.as_ref().is_some_and(DaemonStatus::up) {
            self.starting_since = None;
        }
        let asks = snap.requests.as_ref().map(|r| r.asks.len()).unwrap_or(0);
        if asks > self.last_asks {
            self.knock_left = 8;
            if self.no_tray {
                self.notify_new_asks(&snap);
            }
        }
        self.last_asks = asks;
        self.snap = snap;
        let _ = common::write_json(
            &common::state_file("state.json"),
            &Shared { mode: self.mode().to_string(), no_tray: self.no_tray },
        );
    }

    fn notify_new_asks(&mut self, snap: &Snapshot) {
        let Some(r) = &snap.requests else { return };
        for a in &r.asks {
            if self.notified.contains(&a.id) {
                continue;
            }
            self.notified.push(a.id);
            crate::platform::notify("tunlion", &format!("{} asks for {}. Open tunlion to answer.", a.peer, a.capability));
        }
    }

    pub fn starting(&self) -> bool {
        self.starting_since.is_some_and(|t| t.elapsed() < Duration::from_secs(30))
    }

    pub fn menu(&self) -> Vec<Item> {
        crate::model::build(&Ctx {
            snap: &self.snap,
            mode: self.mode(),
            autostart: self.autostart,
            path: &self.path,
            starting: self.starting(),
        })
    }

    pub fn busy(&self) -> bool {
        common::state_file(common::BUSY).exists()
    }

    pub fn asks(&self) -> usize {
        self.snap.requests.as_ref().map(|r| r.asks.len()).unwrap_or(0)
    }

    /// Every 250 ms. Returns false when the app should exit.
    pub fn tick(&mut self) -> bool {
        self.frame += 1;
        if self.knock_left > 0 {
            self.knock_left -= 1;
        }
        self.ui.retain_mut(|c| !matches!(c.try_wait(), Ok(Some(_))));
        let q = common::state_file(common::QUIT_REQUEST);
        if q.exists() {
            let _ = std::fs::remove_file(&q);
            self.quit();
            return false;
        }
        let r = common::state_file(common::RESTART_REQUEST);
        if r.exists() {
            let _ = std::fs::remove_file(&r);
            // An update replaced the binaries. Start the new tray and exit
            // WITHOUT stopping the daemon: the new tray adopts it by pid.
            log("restarting after an update");
            self.close_ui();
            let mut c = std::process::Command::new(common::tray_exe());
            common::no_window(&mut c);
            let _ = c.arg("--restarted").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
            return false;
        }
        true
    }

    /// Open a view in the window process. That process is single-instance:
    /// a second launch hands its view to the first, so there is at most one
    /// webview.
    pub fn open(&mut self, v: &View) {
        let mut args: Vec<String> = Vec::new();
        match v {
            View::Tray { at } => {
                args.push("--view".into());
                args.push("tray".into());
                if let Some((x, y)) = at {
                    args.push("--at".into());
                    args.push(format!("{x},{y}"));
                }
            }
            View::Window(route) => {
                args.push("--view".into());
                args.push("window".into());
                if !route.is_empty() {
                    args.push("--route".into());
                    args.push(route.clone());
                }
            }
            View::Send => args.extend(["--view".into(), "send".into()]),
            View::Code => args.extend(["--view".into(), "code".into()]),
        }
        let mut c = std::process::Command::new(common::ui_exe());
        common::no_window(&mut c);
        match c.args(&args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
            Ok(child) => self.ui.push(child),
            Err(e) => log(&format!("could not open the window: {e}")),
        }
    }

    fn close_ui(&mut self) {
        for mut c in self.ui.drain(..) {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    pub fn quit(&mut self) {
        self.close_ui();
        self.stop_owned();
        let _ = common::write_json(&common::state_file("state.json"), &Shared { mode: "stopped".into(), no_tray: self.no_tray });
        log("quit");
    }

    /// Run a menu command. Returns false when the app should exit.
    pub fn run(&mut self, cmd: Cmd) -> bool {
        match cmd {
            Cmd::StartDaemon => self.start_daemon(),
            Cmd::Open(v) => self.open(&v),
            Cmd::Accept { id, capability } => {
                let id = id.to_string();
                let r = common::run_cli(&["requests", "approve", &id, "--allow", &capability, "--for", "1d"], Duration::from_secs(20));
                log(&format!("accept {id}: {:?}", r.map(|x| x.0)));
                let _ = self.poll_now.send(());
            }
            Cmd::Decline(id) => {
                let id = id.to_string();
                let r = common::run_cli(&["requests", "deny", &id], Duration::from_secs(20));
                log(&format!("decline {id}: {:?}", r.map(|x| x.0)));
                let _ = self.poll_now.send(());
            }
            Cmd::ToggleAutostart => self.autostart = crate::autostart::toggle(),
            Cmd::AddToPath => {
                match crate::cmdline::add() {
                    Ok(msg) => log(&msg),
                    Err(e) => log(&format!("could not add tunlion to the command line: {e}")),
                }
                self.path = crate::cmdline::state();
            }
            Cmd::RestartOnBundled => {
                // Offered only for an attached, unsupervised daemon that is
                // older or runs a replaced binary.
                log("restarting the running tunlion on this app's copy");
                let _ = common::run_cli(&["down", "--yes"], Duration::from_secs(20));
                for _ in 0..40 {
                    if !common::daemon_status().is_some_and(|s| s.running) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
                self.start_daemon();
            }
            Cmd::SwitchService => {
                // The supervisor stays in charge: re-install its service with
                // this app's binary instead of stopping what it runs.
                let r = common::run_cli(&["up", "--install"], Duration::from_secs(60));
                log(&format!("switched the service to this app's tunlion: {:?}", r.map(|x| x.0)));
                let _ = self.poll_now.send(());
            }
            Cmd::Quit => {
                self.quit();
                return false;
            }
        }
        true
    }
}

/// Ask a process to stop the way `tunlion down` does (SIGTERM on unix), with
/// no libc. Used only for the daemon this app started.
fn terminate(pid: u32) {
    let (prog, args): (&str, Vec<String>) = if cfg!(windows) {
        ("taskkill", vec!["/PID".into(), pid.to_string()])
    } else {
        ("kill", vec!["-TERM".into(), pid.to_string()])
    };
    let mut c = std::process::Command::new(prog);
    c.args(&args);
    common::no_window(&mut c);
    let _ = c.stdout(Stdio::null()).stderr(Stdio::null()).status();
}

/// Is `p` this app's bundled tunlion (the same file, through any symlink)?
pub fn is_ours(p: &Path) -> bool {
    let a = p.canonicalize().ok();
    let b = common::cli_exe().canonicalize().ok();
    a.is_some() && a == b
}

pub fn home() -> PathBuf {
    std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from).unwrap_or_default()
}
