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
use tunlion_desktop_common::{DaemonReply, Shared};

/// How often the CLI is asked, while the app runs (never when it does not).
pub const POLL: Duration = Duration::from_secs(5);
/// Devices change slowly; ask for them less often.
const DEVICES_EVERY: u32 = 3;
/// How often the updater runs while the app runs.
const UPDATE_EVERY: Duration = Duration::from_secs(24 * 3600);

/// Is the Send window process (the single-instance tunlion-desktop)
/// running? It holds `ui.lock` in the state dir while it runs.
fn ui_running() -> bool {
    let p = common::state_file("ui.lock");
    match std::fs::OpenOptions::new().write(true).open(&p) {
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
/// After `status`, the resolver decides which binary runs the rest: the
/// attached daemon's own when it is newer than the app's (#899).
pub struct Poller {
    n: u32,
    devices: Vec<Dev>,
    me: Option<String>,
    cli: common::which_cli::Resolver,
}

impl Poller {
    pub fn new() -> Self {
        Poller { n: 0, devices: Vec::new(), me: None, cli: common::which_cli::Resolver::new() }
    }

    pub fn poll(&mut self) -> Snapshot {
        let t = Duration::from_secs(8);
        let status = common::daemon_status();
        let (choice, why) = self.cli.update(&status);
        if let Some(why) = why {
            log(&format!("cli: {why}"));
        }
        // The menu's counts: a read that did not answer shows none (the
        // menu line then names no counts), and the log says why.
        let requests = match common::read_requests(t) {
            DaemonReply::Answered(r) => Some(r),
            DaemonReply::Refused(why) => {
                log(&format!("requests: {why}"));
                None
            }
            DaemonReply::NoAnswer(n) => {
                log(&format!("requests: {n}"));
                None
            }
        };
        let up = matches!(&status, DaemonReply::Answered(s) if s.up());
        if self.n % DEVICES_EVERY == 0 || (up && self.devices.is_empty()) {
            // A read that did not answer keeps the devices last read.
            match common::run_json(&["devices", "--json"], t) {
                DaemonReply::Answered(v) => self.devices = parse_devices(&v),
                DaemonReply::Refused(why) => log(&format!("devices: {why}")),
                DaemonReply::NoAnswer(n) => log(&format!("devices: {n}")),
            }
        }
        if self.me.is_none() || self.n % DEVICES_EVERY == 0 {
            // This device's name: `set name --json` answers the name other
            // devices list it by (read, not changed, when stdin is not a
            // terminal), read as often as the devices so a rename shows.
            match common::run_json(&["set", "name", "--json"], t) {
                DaemonReply::Answered(v) => {
                    self.me = v.get("value").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(str::to_string).or(self.me.take());
                }
                DaemonReply::Refused(why) => log(&format!("name: {why}")),
                DaemonReply::NoAnswer(n) => log(&format!("name: {n}")),
            }
        }
        self.n += 1;
        Snapshot {
            status,
            requests,
            devices: self.devices.clone(),
            me: self.me.clone(),
            now: common::now_secs(),
            cli_skew: choice.skew,
            cli: choice.cli,
        }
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
                        // null stays unknown: the CLI says offline only when the daemon answered.
                        online: x.get("online").and_then(|o| o.as_bool()),
                        route: x.get("route").and_then(|r| r.as_str()).map(str::to_string),
                        route_shown: x.get("routeShown").and_then(|r| r.as_str()).map(str::to_string),
                        last_seen: x.get("lastSeen").and_then(|t| t.as_u64()),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    // Online first, then most recently seen.
    out.sort_by(|a, b| (b.online == Some(true)).cmp(&(a.online == Some(true))).then(b.last_seen.cmp(&a.last_seen)));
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
    /// The Send window process (tunlion-desktop), while it runs.
    ui: Vec<Child>,
    /// The native app window (`tunlion-popover --window`) while it is open.
    window: Option<Child>,
    /// The first run's popover is still to be shown (Q6).
    first_run: bool,
    /// The popover process (`tunlion-popover`, Slint) while it is open, when
    /// it started, and what it shows.
    popover: Option<Popover>,
    /// The number of the last popover started (each start counts one).
    popover_gen: u64,
    /// The last answer's outcome, shown at the top of the menu for a while
    /// where no notification service could show it.
    pub said: Option<(String, Instant)>,
    pub no_tray: bool,
    pub reduced_motion: bool,
    pub frame: u64,
    pub knock_left: u32,
    last_asks: usize,
    pub path: PathState,
    pub autostart: Option<bool>,
    /// Ask notifications: which asks were announced, and what is on screen.
    notices: crate::notice::Tracker,
    /// The OS notification service, made at the first ask.
    notifier: Option<Box<dyn crate::notifier::Backend>>,
    /// Where the notifier reports presses (the platform loop's channel).
    events: Option<mpsc::Sender<crate::Ev>>,
    /// Confirmations on screen, taken down a few seconds after they show.
    confirmations: Vec<(String, Instant)>,
    /// Under the tray icon, where a popover opened from a notification
    /// goes (set by the platform backend once the icon is placed).
    pub anchor: Option<(i32, i32)>,
    poll_now: mpsc::Sender<()>,
    started: Instant,
    update_checked: Option<Instant>,
    updater: Option<Child>,
}

impl Core {
    pub fn new(poll_now: mpsc::Sender<()>) -> Self {
        // The tray decides which tunlion runs commands; until its first poll
        // that is the app's own (never a choice left in state.json).
        common::which_cli::set_chosen(None);
        let mut c = Core {
            snap: Snapshot::default(),
            owned: None,
            starting_since: None,
            ui: Vec::new(),
            window: None,
            first_run: !common::prefs().first_run_seen,
            popover: None,
            popover_gen: 0,
            said: None,
            no_tray: false,
            reduced_motion: crate::platform::reduced_motion(),
            frame: 0,
            knock_left: 0,
            last_asks: 0,
            path: crate::cmdline::state(),
            autostart: None,
            notices: Default::default(),
            notifier: None,
            events: None,
            confirmations: Vec::new(),
            anchor: None,
            poll_now,
            started: Instant::now(),
            update_checked: None,
            updater: None,
        };
        c.autostart = crate::autostart::init();
        if let PathState::Other { path, from } = &c.path {
            log(&format!("command line: another tunlion at {path}{}, left alone", from.as_deref().map(|f| format!(" ({f})")).unwrap_or_default()));
        }
        c.adopt_or_start();
        c
    }

    pub fn mode(&self) -> &'static str {
        let up = self.snap.up();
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
        // The record holds the pid AND that process's start time: a pid the
        // OS has since given to another daemon does not match.
        let rec = common::read_json::<serde_json::Value>(&common::state_file(common::OWNED_DAEMON));
        let recorded: Option<u32> = rec.as_ref().and_then(|v| v.get("pid").and_then(|p| p.as_u64())).map(|p| p as u32);
        let rec_start = rec.as_ref().and_then(|v| v.get("start").and_then(|s| s.as_str()).map(str::to_string));
        match &st {
            DaemonReply::Answered(s) if s.up() || s.running => {
                let same_start = rec_start.is_some() && recorded.and_then(common::process_start_id) == rec_start;
                if recorded.is_some() && recorded == s.pid && same_start {
                    log(&format!("adopted the daemon this app started, pid {}", s.pid.unwrap_or(0)));
                    self.owned = Some(Owned { child: None, pid: s.pid.unwrap_or(0) });
                } else {
                    log("attached to a running tunlion; it keeps running on Quit");
                    let _ = std::fs::remove_file(common::state_file(common::OWNED_DAEMON));
                }
            }
            DaemonReply::Answered(_) => {
                let _ = std::fs::remove_file(common::state_file(common::OWNED_DAEMON));
                self.start_daemon();
            }
            // Not known whether one runs: start ours all the same. `up`
            // itself finds a running daemon and never starts a second.
            DaemonReply::Refused(why) => {
                log(&format!("status: {why}; starting tunlion"));
                let _ = std::fs::remove_file(common::state_file(common::OWNED_DAEMON));
                self.start_daemon();
            }
            DaemonReply::NoAnswer(n) => {
                log(&format!("status: {n}; starting tunlion"));
                let _ = std::fs::remove_file(common::state_file(common::OWNED_DAEMON));
                self.start_daemon();
            }
        }
        self.snap.status = st;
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
        // Always the app's own binary: this is the daemon the app owns.
        let mut cmd = common::sidecar_command(&["up"]);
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
                let start = common::process_start_id(pid);
                let _ = common::write_json(&common::state_file(common::OWNED_DAEMON), &serde_json::json!({ "pid": pid, "start": start }));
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
        let child_alive = o.child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None)));
        // `down` stops whatever daemon serves this config, so it runs only
        // when `status --json`, asked right now, names OUR pid. If our `up`
        // lost a start race, it only follows another daemon's log: then just
        // our own child is stopped, never the other daemon.
        let named = match common::daemon_status() {
            DaemonReply::Answered(s) => s.pid == Some(o.pid),
            // Not known to be ours: `down` could stop someone else's.
            DaemonReply::Refused(why) => {
                log(&format!("status: {why}"));
                false
            }
            DaemonReply::NoAnswer(n) => {
                log(&format!("status: {n}"));
                false
            }
        };
        let still_ours = child_alive || named;
        if named {
            log(&format!("stopping the daemon this app started, pid {}", o.pid));
            match common::run_cli(&["down", "--yes"], Duration::from_secs(20)) {
                DaemonReply::Answered(_) => {}
                DaemonReply::Refused(e) if child_alive => {
                    log(&format!("`tunlion down` said no ({e}); signalling our child directly"));
                    terminate(o.pid);
                }
                DaemonReply::NoAnswer(n) if child_alive => {
                    log(&format!("`tunlion down`: {n}; signalling our child directly"));
                    terminate(o.pid);
                }
                DaemonReply::Refused(e) => log(&format!("`tunlion down` said no: {e}")),
                DaemonReply::NoAnswer(n) => log(&format!("`tunlion down`: {n}")),
            }
        } else if child_alive {
            log(&format!("our `up` (pid {}) is not the running daemon; stopping only it", o.pid));
            terminate(o.pid);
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
                let other = match &snap.status {
                    DaemonReply::Answered(s) if s.running => s.pid.filter(|p| *p != o.pid),
                    // Only a status that answered names another daemon.
                    DaemonReply::Answered(_) | DaemonReply::Refused(_) | DaemonReply::NoAnswer(_) => None,
                };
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
            } else if matches!(&snap.status, DaemonReply::Answered(s) if s.pid != Some(o.pid) && s.running) {
                self.owned = None;
            }
        }
        if snap.up() {
            self.starting_since = None;
        }
        let asks = snap.requests.as_ref().map(|r| r.asks.len()).unwrap_or(0);
        if asks > self.last_asks {
            self.knock_left = 8;
        }
        self.notify_asks(&snap);
        self.last_asks = asks;
        self.snap = snap;
        let _ = common::write_json(
            &common::state_file("state.json"),
            &Shared {
                mode: self.mode().to_string(),
                no_tray: self.no_tray,
                cli: self.snap.cli.as_ref().map(|p| p.display().to_string()),
                autostart: self.autostart,
            },
        );
    }

    /// The channel the notifier reports presses on.
    pub fn set_events(&mut self, tx: mpsc::Sender<crate::Ev>) {
        self.events = Some(tx);
    }

    /// Announce new asks and take down the ones answered elsewhere, with or
    /// without a tray icon.
    fn notify_asks(&mut self, snap: &Snapshot) {
        // TUNLION_DESKTOP_NO_NOTICES: a test or benchmark tray fed fixture
        // asks never puts them on screen as notifications.
        if std::env::var_os("TUNLION_DESKTOP_NO_NOTICES").is_some() {
            return;
        }
        let up = self.notices.observe(snap.requests.as_ref(), snap.now);
        if up.show.is_none() && up.withdraw.is_empty() {
            return;
        }
        if self.notifier.is_none() && up.show.is_some() {
            self.notifier = self.events.clone().and_then(crate::notifier::backend);
        }
        for k in &up.withdraw {
            if let Some(n) = self.notifier.as_mut() {
                n.withdraw(k);
                log(&format!("notifications: withdrew {k} (answered elsewhere)"));
            }
        }
        if let Some(n) = &up.show {
            let buttons = match (&n.accept, n.decline) {
                (Some(_), _) => "with buttons",
                (None, true) => "Decline only",
                (None, false) => "no buttons",
            };
            log(&format!("notifications: {} ({buttons})", n.key));
            match self.notifier.as_mut() {
                Some(b) => b.show(n),
                // No notification service: say it the old way.
                None => crate::platform::notify(&n.title, &n.body),
            }
        }
    }

    /// Show a short line in place of the notification `key`, then take it
    /// down after a few seconds.
    fn confirm(&mut self, n: &crate::notice::Notice) {
        if let Some(b) = self.notifier.as_mut() {
            b.show(n);
            self.confirmations.retain(|(k, _)| *k != n.key);
            self.confirmations.push((n.key.clone(), Instant::now()));
        }
    }

    /// A notification was pressed. Accept and Decline read the asks again
    /// and act only on the same ask, still pending, through the menu's own
    /// command (`answer`).
    fn on_notice(&mut self, key: &str, act: crate::notice::Act) {
        use crate::notice::{Act, Resolution, resolve};
        // A click on the body opens the asks and leaves the notification
        // (and its buttons) where it is; anything else is done with it.
        let shown = if act == Act::Open { None } else { self.notices.take(key) };
        let first = self.notices.first_ask(key).or(shown.as_ref().and_then(|s| s.asks.first().map(|a| a.id)));
        if matches!(act, Act::Accept | Act::Decline) {
            // Reading the asks again and answering take seconds: a worker
            // does both, and the result comes back as Cmd::NoticeDone. The
            // tray's event loop (AppKit's main thread on macOS) never waits.
            let (key, tx, poll_now) = (key.to_string(), self.events.clone(), self.poll_now.clone());
            std::thread::spawn(move || {
                // A read that did not answer is passed as none: `resolve`
                // then says it couldn't check the ask, and nothing is done.
                let fresh = match common::read_requests(Duration::from_secs(8)) {
                    DaemonReply::Answered(r) => Some(r),
                    DaemonReply::Refused(why) => {
                        log(&format!("notifications: {key}: requests: {why}"));
                        None
                    }
                    DaemonReply::NoAnswer(n) => {
                        log(&format!("notifications: {key}: requests: {n}"));
                        None
                    }
                };
                let r = resolve(&key, shown.as_ref(), act, fresh.as_ref());
                let n = match r {
                    Resolution::Answer(cmd, p) => {
                        log(&format!("notifications: {key} {act:?}: answering"));
                        let ran = answer_cli(&cmd);
                        let _ = poll_now.send(());
                        let clock = match &cmd {
                            Cmd::Accept { window, .. } => {
                                crate::notice::window_secs(window).and_then(|s| crate::notifier::clock(common::now_secs() + s))
                            }
                            _ => None,
                        };
                        crate::notice::answered(&key, &cmd, &p, &ran, clock.as_deref())
                    }
                    Resolution::Refuse(n) => {
                        log(&format!("notifications: {key} {act:?}: not acted on: the ask is gone, changed or unknown"));
                        n
                    }
                    Resolution::Open | Resolution::Nothing => return,
                };
                if let Some(tx) = tx {
                    let _ = tx.send(crate::Ev::Cmd(Cmd::NoticeDone { key, notice: n }));
                }
            });
            return;
        }
        let r = resolve(key, shown.as_ref(), act, None);
        log(&format!("notifications: {key} {act:?}: {}", if r == Resolution::Open { "opening the asks" } else { "nothing to do" }));
        if r == Resolution::Open {
            // The popover, on that ask, under the icon: Decline, Accept and
            // a length, without the whole window.
            match first {
                Some(id) => self.open(&View::Ask { id, at: self.anchor }),
                None => self.open(&View::Tray { at: self.anchor }),
            }
        }
    }

    /// Run an answer the popover handed over, on a worker: a fresh read of
    /// the asks, the same-ask check, the CLI, then Cmd::PopoverDone. It
    /// came on the stdout pipe of popover `gen`, which only this tray holds.
    fn answer_for_popover(&mut self, launch: u64, req: common::answer::AnswerRequest) {
        if !from_our_popover(launch, self.popover_gen) {
            log(&format!("popover answer {}: not from a popover this tray started; ignored", req.id));
            return;
        }
        let (tx, poll_now) = (self.events.clone(), self.poll_now.clone());
        std::thread::spawn(move || {
            use common::answer::{outcome, plan};
            // "Today" runs to the local midnight after the press.
            let today = common::length::today_minutes(req.at);
            // `plan` reads none as "the service didn't answer": nothing is done.
            let fresh = match common::read_requests(Duration::from_secs(8)) {
                DaemonReply::Answered(r) => Some(r),
                DaemonReply::Refused(why) => {
                    log(&format!("popover answer {}: requests: {why}", req.id));
                    None
                }
                DaemonReply::NoAnswer(n) => {
                    log(&format!("popover answer {}: requests: {n}", req.id));
                    None
                }
            };
            let result = match plan(&req, fresh.as_ref(), common::now_secs(), today) {
                Ok(args) => {
                    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
                    let cli = common::run_cli_said(&argv, Duration::from_secs(20));
                    log(&format!("popover answer {}: {} {}: {}", req.id, args[1], args.get(5).map(String::as_str).unwrap_or(""), ran_words(&cli)));
                    let _ = poll_now.send(());
                    outcome(&req, cli)
                }
                Err(r) => r,
            };
            log(&format!("popover answer {}: {:?}", req.id, result.outcome));
            if let Some(tx) = tx {
                let _ = tx.send(crate::Ev::Cmd(Cmd::PopoverDone { launch, result }));
            }
        });
    }

    /// Report an answer to the popover that asked, on its stdin, while it is
    /// open; else as a notification.
    fn popover_done(&mut self, launch: u64, result: common::answer::AnswerResult) {
        if let Some(p) = self.popover.as_mut().filter(|p| p.launch == launch)
            && matches!(p.child.try_wait(), Ok(None))
            && let Some(stdin) = p.stdin.as_mut()
        {
            use std::io::Write;
            let line = serde_json::to_string(&result).unwrap_or_default();
            if writeln!(stdin, "{line}").and_then(|_| stdin.flush()).is_ok() {
                return;
            }
        }
        self.tell(&result);
    }

    /// Show an answer's outcome as a notification.
    fn tell(&mut self, result: &common::answer::AnswerResult) {
        log(&format!("popover answer {}: reported by notification", result.id));
        if self.notifier.is_none() {
            self.notifier = self.events.clone().and_then(crate::notifier::backend);
        }
        let n = crate::notice::Notice { key: format!("popover-{}", result.id), title: result.text.clone(), body: String::new(), accept: None, decline: false };
        if self.notifier.is_some() {
            self.confirm(&n);
        } else {
            crate::platform::notify(&n.title, "");
        }
        // Where no notification service shows it (or it is missed), the
        // menu says it too, at the top, for a few minutes.
        self.said = Some((result.text.clone(), Instant::now()));
    }

    /// Accept or Decline from the menu: the same command a notification's
    /// buttons run (`answer_cli`).
    fn answer(&mut self, cmd: &Cmd) -> common::Ran {
        let ran = answer_cli(cmd);
        let _ = self.poll_now.send(());
        ran
    }

    pub fn starting(&self) -> bool {
        self.starting_since.is_some_and(|t| t.elapsed() < Duration::from_secs(30))
    }

    pub fn menu(&self) -> Vec<Item> {
        let mut m = crate::model::build(&Ctx {
            snap: &self.snap,
            mode: self.mode(),
            autostart: self.autostart,
            path: &self.path,
            starting: self.starting(),
            updates: common::updates_apply_here(),
            notifications_off: crate::notifier::off(),
        });
        if let Some((text, _)) = &self.said {
            m.insert(0, Item::Label(text.clone()));
            m.insert(1, Item::Sep);
        }
        m
    }

    pub fn busy(&self) -> bool {
        common::state_file(common::BUSY).exists()
    }

    /// The waiting count the menu shows: the asks, and every signed request
    /// this device may answer (the one request model's kind 2 card).
    pub fn asks(&self) -> usize {
        self.snap
            .requests
            .as_ref()
            .map(|r| r.asks.len() + r.access_requests.iter().filter(|q| q.card_here()).count())
            .unwrap_or(0)
    }

    /// Every 250 ms. Returns false when the app should exit.
    pub fn tick(&mut self) -> bool {
        self.frame += 1;
        if self.knock_left > 0 {
            self.knock_left -= 1;
        }
        // A popover that ended leaves no note behind (its own, by its pid).
        self.ui.retain_mut(|c| match c.try_wait() {
            Ok(Some(_)) => {
                let _ = common::take_panic_note(c.id());
                false
            }
            _ => true,
        });
        if let Some(Ok(Some(st))) = self.window.as_mut().map(Child::try_wait) {
            let pid = self.window.take().map_or(0, |w| w.id());
            clear_code_busy();
            say_window_ended(pid, st);
        }
        self.first_run_popover();
        // The native window's requests: start tunlion, and Start at login.
        let s = common::state_file(common::START_REQUEST);
        if s.exists() {
            let _ = std::fs::remove_file(&s);
            self.start_daemon();
        }
        let t = common::state_file(common::TRAY_SET_REQUEST);
        if let Ok(req) = std::fs::read_to_string(&t) {
            let _ = std::fs::remove_file(&t);
            self.tray_set(req.trim());
        }
        if let Some(p) = self.popover.as_mut() {
            match p.child.try_wait() {
                Ok(None) => {}
                Ok(Some(st)) => {
                    if !st.success() {
                        log(&format!("the popover ended with {st}"));
                    }
                    self.popover = None;
                }
                Err(_) => self.popover = None,
            }
        }
        // The popover, the window and the launcher ask for a window
        // (Details, Open tunlion, Send, Make a code) through a request file,
        // so the tray's own rules apply: one window, the AppImage's working
        // directory.
        let o = common::state_file(common::OPEN_VIEW_REQUEST);
        if let Ok(req) = std::fs::read_to_string(&o) {
            let _ = std::fs::remove_file(&o);
            if let Some(v) = view_request(&req) {
                self.open(&v);
            }
        }
        if self.said.as_ref().is_some_and(|(_, t)| t.elapsed() > SAID_FOR) {
            self.said = None;
        }
        if self.updater.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(Some(_)))) {
            self.updater = None;
        }
        let q = common::state_file(common::QUIT_REQUEST);
        if q.exists() {
            let _ = std::fs::remove_file(&q);
            self.quit();
            return false;
        }
        let u = common::state_file(common::PREPARE_UPDATE);
        if u.exists() {
            let _ = std::fs::remove_file(&u);
            // An update is about to be installed. Step aside completely: the
            // window, the daemon this app started (its binary is the bundled
            // one), and this process. The updater relaunches the app once
            // the files are replaced; the new tray starts the daemon again.
            log("stepping aside for an update");
            self.quit();
            return false;
        }
        self.maybe_check_update();
        // Notifications off (#903): ask the OS again every 30 s, so the menu
        // line goes once they are turned on. Never while they are on.
        if self.frame % 120 == 0 && crate::notifier::off() {
            crate::notifier::recheck();
        }
        if !self.confirmations.is_empty() && self.frame % 4 == 0 {
            let done: Vec<String> =
                self.confirmations.iter().filter(|(_, t)| t.elapsed() > Duration::from_secs(8)).map(|(k, _)| k.clone()).collect();
            self.confirmations.retain(|(_, t)| t.elapsed() <= Duration::from_secs(8));
            for k in done {
                if let Some(b) = self.notifier.as_mut() {
                    b.withdraw(&k);
                }
            }
        }
        true
    }

    /// Check for an update a minute after start, then once a day. Never on
    /// a .deb or .rpm, which its package manager updates.
    fn maybe_check_update(&mut self) {
        // TUNLION_DESKTOP_NO_UPDATE_CHECK: the weight harness measures the app, not
        // an updater run against the real manifest.
        if !common::updates_apply_here() || self.started.elapsed() < Duration::from_secs(60) || std::env::var_os("TUNLION_DESKTOP_NO_UPDATE_CHECK").is_some() {
            return;
        }
        if self.update_checked.is_some_and(|t| t.elapsed() < UPDATE_EVERY) {
            return;
        }
        let last = common::prefs().last_update_check;
        if self.update_checked.is_none() && common::now_secs().saturating_sub(last) < UPDATE_EVERY.as_secs() {
            self.update_checked = Some(Instant::now());
            return;
        }
        self.update_checked = Some(Instant::now());
        self.check_update(false);
    }

    /// Run the updater (the window process with `--check-update`, which
    /// creates no window). `manual` reports the outcome as a notification.
    fn check_update(&mut self, manual: bool) {
        let mut c = std::process::Command::new(common::launcher());
        common::no_window(&mut c);
        c.arg("--check-update");
        if manual {
            c.arg("--manual");
        }
        match c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
            // Kept apart from the windows: stepping aside for the update must
            // not stop the updater itself.
            Ok(child) => self.updater = Some(child),
            Err(e) => log(&format!("could not run the updater: {e}")),
        }
    }

    pub fn open(&mut self, v: &View) {
        // The menu's "Choose how long…" names no place: under the icon.
        if let (View::Ask { id, at: None }, Some(at)) = (v, self.anchor) {
            return self.open(&View::Ask { id: *id, at: Some(at) });
        }
        match v {
            View::Tray { at } | View::Ask { at, .. } => {
                let ask = if let View::Ask { id, .. } = v { Some(*id) } else { None };
                let exe = common::popover_exe();
                if !exe.is_file() {
                    log(&format!("no popover at {}", exe.display()));
                    return;
                }
                self.open_popover(&exe, ask, *at, false);
            }
            // The native window (Q1), on a screen; Make a code is its sheet.
            View::Window(route) => self.open_window(route),
            View::Code => self.open_window("code"),
            View::Send => self.open_send(),
        }
    }

    /// Open the native window on `route` (a deep link). One window: a live
    /// one is brought to the front on the new route, never closed (it may
    /// hold a code in progress, a sheet, a page); none, or one that ended,
    /// is started.
    fn open_window(&mut self, route: &str) {
        let exe = common::popover_exe();
        if !exe.is_file() {
            log(&format!("no window at {}", exe.display()));
            return;
        }
        if let Err(e) = open_or_focus(&mut self.window, &exe, &window_args(route, self.snap.me.as_deref()), route) {
            log(&format!("could not open the native window: {e}"));
        }
    }

    /// The first run after install: the popover once, anchored to the icon,
    /// so the person sees where tunlion lives (Q6). Where there is no tray
    /// the window opens instead. Waits for the icon to be placed (a few
    /// seconds), or 8 s where it never reports a place.
    fn first_run_popover(&mut self) {
        if !self.first_run || (self.anchor.is_none() && !self.no_tray && self.started.elapsed() < Duration::from_secs(8)) {
            return;
        }
        self.first_run = false;
        let mut p = common::prefs();
        p.first_run_seen = true;
        common::save_prefs(&p);
        if self.no_tray {
            self.open_window("");
            return;
        }
        let exe = common::popover_exe();
        let at = self.anchor;
        if !exe.is_file() || !self.open_popover(&exe, None, at, true) {
            log("first run: the popover could not open");
        }
    }

    /// A tray setting from the native window: `login on|off`.
    fn tray_set(&mut self, req: &str) {
        let on = req.ends_with(" on");
        if req.starts_with("login ") && self.autostart.is_some_and(|a| a != on) {
            self.autostart = crate::autostart::toggle();
        }
    }

    /// Start the Slint popover, after closing one already open (a second
    /// click opens it afresh, on the newest asks). False when it could not
    /// be started.
    /// Answers come back on the popover's stdout (one JSON line each, read by
    /// a thread of this tray) and results go to its stdin: only a popover
    /// this tray started can ask it to grant anything.
    fn open_popover(&mut self, exe: &Path, ask: Option<u64>, at: Option<(i32, i32)>, first: bool) -> bool {
        self.close_popover();
        let mut c = std::process::Command::new(exe);
        common::no_window(&mut c);
        c.args(popover_args(ask, at, self.snap.me.as_deref()));
        if first {
            c.arg("--first");
        }
        // When the click happened, for the click-to-first-frame figure the
        // popover writes to TUNLION_POPOVER_TIMING (benchmarks only).
        let t0 = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        c.env("TUNLION_POPOVER_T0_NS", t0.to_string());
        match c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() {
            Ok(mut child) => {
                // Windows lets only the foreground process (the tray, which
                // took the click) hand the foreground on; without it the
                // popover would open behind and never get focus to lose.
                #[cfg(windows)]
                unsafe {
                    let _ = windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(child.id());
                }
                self.popover_gen += 1;
                let launch = self.popover_gen;
                if let (Some(out), Some(tx)) = (child.stdout.take(), self.events.clone()) {
                    std::thread::spawn(move || {
                        use std::io::BufRead;
                        for line in std::io::BufReader::new(out).lines() {
                            let Ok(line) = line else { break };
                            let cmd = match serde_json::from_str::<common::answer::AnswerRequest>(&line) {
                                Ok(req) => Cmd::PopoverAnswer { launch, req },
                                Err(e) => match serde_json::from_str::<common::answer::ExtendRequest>(&line) {
                                    Ok(req) => Cmd::PopoverExtend { launch, req },
                                    Err(_) => {
                                        log(&format!("popover {launch}: unreadable line ({e})"));
                                        continue;
                                    }
                                },
                            };
                            if tx.send(crate::Ev::Cmd(cmd)).is_err() {
                                break;
                            }
                        }
                    });
                }
                let stdin = child.stdin.take();
                self.popover = Some(Popover { child, launch, stdin });
                true
            }
            Err(e) => {
                log(&format!("could not open the popover: {e}"));
                false
            }
        }
    }

    fn close_popover(&mut self) {
        if let Some(mut p) = self.popover.take() {
            drop(p.stdin.take());
            let _ = p.child.kill();
            let _ = p.child.wait();
        }
    }

    /// Open Send in the window process (tunlion-desktop, single-instance:
    /// a second launch hands its view to the first).
    fn open_send(&mut self) {
        let mut c = std::process::Command::new(common::ui_exe());
        common::no_window(&mut c);
        // Under an AppImage, the bundled WebKit finds its helper processes
        // relative to $APPDIR/usr, where the AppImage's runner works from.
        // Set it here rather than trust the tray's own directory.
        if let Some(d) = ui_dir(std::env::var_os("APPDIR")).filter(|d| d.is_dir()) {
            c.current_dir(d);
        }
        match c.args(["--view", "send"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
            Ok(child) => self.ui.push(child),
            Err(e) => log(&format!("could not open Send: {e}")),
        }
    }

    /// Close the Send window process the polite way first: it is asked to
    /// exit, so a send in progress ends. Only a process that has not exited
    /// after a few seconds is killed. The request also reaches a window
    /// process this tray did not start (one the launcher opened).
    fn close_ui(&mut self) {
        let req = common::state_file(common::UI_CLOSE_REQUEST);
        let _ = common::write_atomic(&req, b"close");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            self.ui.retain_mut(|c| !matches!(c.try_wait(), Ok(Some(_))));
            if self.ui.is_empty() && !ui_running() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        for mut c in self.ui.drain(..) {
            log("the window did not close in time; ending it");
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_file(&req);
        // A code the native window was making ends with it: the CLI
        // withdraws the code when the window's pipe to it closes.
        if let Some(mut w) = self.window.take() {
            let _ = w.kill();
            let _ = w.wait();
            clear_code_busy();
        }
    }

    pub fn quit(&mut self) {
        // No notification outlives the app that would act on it.
        if let Some(b) = self.notifier.as_mut() {
            for k in self.notices.keys().into_iter().chain(self.confirmations.drain(..).map(|(k, _)| k)) {
                b.withdraw(&k);
            }
        }
        self.close_popover();
        self.close_ui();
        self.stop_owned();
        let _ = common::write_json(&common::state_file("state.json"), &Shared { mode: "stopped".into(), no_tray: self.no_tray, cli: None, autostart: self.autostart });
        log("quit");
    }

    /// Run a menu command. Returns false when the app should exit.
    pub fn run(&mut self, cmd: Cmd) -> bool {
        match cmd {
            Cmd::StartDaemon => self.start_daemon(),
            Cmd::Open(v) => self.open(&v),
            Cmd::Accept { .. } | Cmd::Decline(_) => {
                self.answer(&cmd);
            }
            // The heads-up's Extend: a new grant ending where the CLI says
            // Extend takes it (`grants --json` `access.extends_to`), then the
            // old one revoked by name (#1002's object commands; nothing
            // writes the capability store). A change that needs owner proof
            // is queued and said so: it has not happened.
            Cmd::Extend { device, key, capability, window } => {
                use common::grants::{self as g, Outcome};
                let t = Duration::from_secs(20);
                // Its grants by its key, as `requests --json` named it.
                let run = |a: Vec<String>| {
                    let a: Vec<&str> = a.iter().map(String::as_str).collect();
                    g::outcome(&common::run_cli(&a, t))
                };
                // A read of the grants that did not answer is said as that,
                // never as "no grant to extend here".
                let (old, r) = match g::read(t) {
                    DaemonReply::Answered(all) => {
                        let old = g::for_cap(&all, &key, &capability).cloned();
                        let r = match old.as_ref().map(|o| (o, g::extend_args(&[o], &device))) {
                            Some((_, steps)) if !steps.is_empty() => match run(steps[0].clone()) {
                                Outcome::Signed => run(steps[1].clone()),
                                other => other,
                            },
                            Some(_) => Outcome::Refused("it already ends with the code or enrolment it rests on".into()),
                            None => Outcome::Refused("no grant to extend here".into()),
                        };
                        (old, r)
                    }
                    DaemonReply::Refused(why) => (None, Outcome::Refused(why)),
                    DaemonReply::NoAnswer(n) => (None, Outcome::NoAnswer(n)),
                };
                log(&format!("extend {device} {capability} by {window}: {r:?}"));
                let to = old.as_ref().and_then(|o| o.access.as_ref()?.extends_to);
                let n = crate::notice::extend_result(&device, &capability, &r, to);
                if self.notifier.is_none() {
                    self.notifier = self.events.clone().and_then(crate::notifier::backend);
                }
                match self.notifier.is_some() {
                    true => self.confirm(&n),
                    false => crate::platform::notify(&n.title, &n.body),
                }
                let _ = self.poll_now.send(());
            }
            Cmd::Notice { key, act } => self.on_notice(&key, act),
            Cmd::NoticeDone { notice, .. } => self.confirm(&notice),
            Cmd::PopoverAnswer { launch, req } => self.answer_for_popover(launch, req),
            Cmd::PopoverDone { launch, result } => self.popover_done(launch, result),
            // Extend from the popover's Ending soon: only an end that a fresh
            // read still shows coming, moved an hour, through the Extend above.
            Cmd::PopoverExtend { launch, req } => {
                if !from_our_popover(launch, self.popover_gen) {
                    log(&format!("popover extend {}: not from a popover this tray started; ignored", req.extend));
                    return true;
                }
                // Only a read that answered can say nothing ends soon; one
                // that did not answer is said as that.
                let window = match common::read_requests(Duration::from_secs(8)) {
                    DaemonReply::Answered(fresh) => common::answer::extend_window(&req, Some(&fresh), common::now_secs())
                        .ok_or_else(|| common::grants::Outcome::Refused("nothing of it ends soon any more".into())),
                    DaemonReply::Refused(why) => Err(common::grants::Outcome::Refused(why)),
                    DaemonReply::NoAnswer(n) => Err(common::grants::Outcome::NoAnswer(n)),
                };
                match window {
                    Ok(window) => return self.run(Cmd::Extend { device: req.extend, key: req.key.unwrap_or_default(), capability: req.capability, window }),
                    Err(why) => {
                        log(&format!("popover extend {}: not extended: {why:?}", req.extend));
                        let n = crate::notice::extend_result(&req.extend, &req.capability, &why, None);
                        if self.notifier.is_none() {
                            self.notifier = self.events.clone().and_then(crate::notifier::backend);
                        }
                        match self.notifier.is_some() {
                            true => self.confirm(&n),
                            false => crate::platform::notify(&n.title, &n.body),
                        }
                    }
                }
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
                    // Wait while a status that answered says it still runs;
                    // a status that did not answer is asked again.
                    match common::daemon_status() {
                        DaemonReply::Answered(s) if !s.running => break,
                        DaemonReply::Answered(_) => {}
                        DaemonReply::Refused(why) => log(&format!("status: {why}")),
                        DaemonReply::NoAnswer(n) => log(&format!("status: {n}")),
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
                self.start_daemon();
            }
            Cmd::NotificationSettings => open_notification_settings(),
            Cmd::CheckUpdate => {
                self.update_checked = Some(Instant::now());
                self.check_update(true);
            }
            Cmd::Quit => {
                self.quit();
                return false;
            }
        }
        true
    }
}

/// macOS: System Settings, at Notifications, where the person turns them
/// on for tunlion. The menu offers it only on macOS.
fn open_notification_settings() {
    #[cfg(target_os = "macos")]
    match std::process::Command::new("open")
        .arg("x-apple.systempreferences:com.apple.Notifications-Settings.extension")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(mut c) => {
            std::thread::spawn(move || {
                let _ = c.wait();
            });
        }
        Err(e) => log(&format!("could not open System Settings: {e}")),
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

/// Accept or Decline an ask: the one command the menu and the
/// notifications share. How its run ended. Blocks for up to 20 s.
pub fn answer_cli(cmd: &Cmd) -> common::Ran {
    let r = match cmd {
        Cmd::Accept { id, capability, window } => {
            let id = id.to_string();
            let r = common::run_cli(&["requests", "approve", &id, "--allow", capability, "--for", window], Duration::from_secs(20));
            log(&format!("accept {id}: {}", ran_words(&r)));
            r
        }
        Cmd::Decline(id) => {
            let id = id.to_string();
            let r = common::run_cli(&["requests", "deny", &id], Duration::from_secs(20));
            log(&format!("decline {id}: {}", ran_words(&r)));
            r
        }
        _ => return DaemonReply::Refused(common::Exited { code: 2, out: "only Accept and Decline answer an ask".into() }),
    };
    r
}

/// How a run ended, for the log.
fn ran_words(r: &common::Ran) -> String {
    match r {
        DaemonReply::Answered(_) => "done".into(),
        DaemonReply::Refused(e) => format!("exit {}: {e}", e.code),
        DaemonReply::NoAnswer(n) => n.to_string(),
    }
}

/// A running popover: its process, its number, and the pipe its answers'
/// results go back on.
struct Popover {
    child: Child,
    launch: u64,
    stdin: Option<std::process::ChildStdin>,
}

/// How long the menu shows the last answer's outcome.
const SAID_FOR: Duration = Duration::from_secs(5 * 60);

/// The icon pulses while the window shows a code (`busy` says `code`). A
/// window the tray has reaped shows nothing, so the pulse stops with it,
/// however the window ended.
fn clear_code_busy() {
    let p = common::state_file(common::BUSY);
    if std::fs::read(&p).is_ok_and(|b| b == b"code") {
        let _ = std::fs::remove_file(p);
    }
}

/// The one decision on opening the window: a live window process (in
/// `slot`) is asked to come to the front on `route`
/// ([`common::WINDOW_ROUTE_REQUEST`]); none, or one that has ended, is
/// replaced by a new one started as `exe ARGS`. True when it focused.
pub fn open_or_focus(slot: &mut Option<Child>, exe: &Path, args: &[String], route: &str) -> std::io::Result<bool> {
    if let Some(w) = slot.as_mut()
        && matches!(w.try_wait(), Ok(None))
    {
        common::write_atomic(&common::state_file(common::WINDOW_ROUTE_REQUEST), route.as_bytes())?;
        return Ok(true);
    }
    if let Some(mut old) = slot.take() {
        // Ended before a tick noticed: said here, with its own note.
        if let Ok(Some(st)) = old.try_wait() {
            say_window_ended(old.id(), st);
        }
        clear_code_busy();
    }
    // A request left for a window that is gone is not the new one's.
    let _ = std::fs::remove_file(common::state_file(common::WINDOW_ROUTE_REQUEST));
    let mut c = std::process::Command::new(exe);
    common::no_window(&mut c);
    c.args(args);
    *slot = Some(c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?);
    Ok(false)
}

/// A window process `pid` that ended on its own with a failure (a panic
/// aborts it) is said, never gone without a word, with the panic it noted
/// (its own note, by its pid). One this tray ended (a new window replacing
/// it) was taken out first and is not here.
fn say_window_ended(pid: u32, st: std::process::ExitStatus) {
    let panic = common::take_panic_note(pid);
    if let Some(body) = window_ended_line(st.success(), panic.as_deref()) {
        log(&format!("window ended ({st}): {}", panic.as_deref().unwrap_or("no panic noted")));
        crate::platform::notify("tunlion's window closed", &body);
    }
}

/// What the tray says when its window process ended: nothing for a window
/// that closed normally; else that it stopped, and the panic it noted when
/// there is one. Pure.
pub fn window_ended_line(success: bool, panic: Option<&str>) -> Option<String> {
    if success {
        return None;
    }
    let why = panic.map(str::trim).filter(|p| !p.is_empty()).map(|p| format!(" ({})", p.chars().take(160).collect::<String>())).unwrap_or_default();
    Some(format!("It stopped after an error{why}. Open it again from the menu."))
}

/// Is an answer from a popover this tray started? `launch` is the number
/// its stdout reader was given (0: none, as for a file or another
/// program, which have no way in), `last` the newest one started. A
/// popover closed since still counts: its press came before the close.
/// Pure.
pub fn from_our_popover(launch: u64, last: u64) -> bool {
    launch >= 1 && launch <= last
}

/// The popover's arguments: the ask a notification was clicked for, the
/// point under (or above) the icon in physical pixels, and this device's
/// name when the tray knows it. Pure.
pub fn popover_args(ask: Option<u64>, at: Option<(i32, i32)>, me: Option<&str>) -> Vec<String> {
    let mut a = Vec::new();
    if let Some(id) = ask {
        a.extend(["--ask".to_string(), id.to_string()]);
    }
    if let Some((x, y)) = at {
        a.extend(["--at".to_string(), format!("{x},{y}")]);
    }
    if let Some(me) = me.filter(|m| !m.is_empty()) {
        a.extend(["--me".to_string(), me.to_string()]);
    }
    a
}

/// The native window's arguments: `--window`, the deep link, this device's
/// name. Pure.
pub fn window_args(route: &str, me: Option<&str>) -> Vec<String> {
    let mut a = vec!["--window".to_string()];
    if !route.is_empty() {
        a.extend(["--route".to_string(), route.to_string()]);
    }
    if let Some(me) = me.filter(|m| !m.is_empty()) {
        a.extend(["--me".to_string(), me.to_string()]);
    }
    a
}

/// What was asked to open (OPEN_VIEW_REQUEST): `window ROUTE`,
/// `send` or `code`. The route keeps only the characters a screen name
/// uses. None for anything else. Pure.
pub fn view_request(req: &str) -> Option<View> {
    let req = req.trim();
    let (verb, rest) = req.split_once(' ').unwrap_or((req, ""));
    match verb {
        // `:` and `,` name a group of join-key members (`device=group:t:ci`).
        "window" => Some(View::Window(rest.trim().chars().filter(|c| c.is_ascii_alphanumeric() || "=-_.%:,".contains(*c)).take(80).collect())),
        "send" => Some(View::Send),
        "code" => Some(View::Code),
        _ => None,
    }
}

/// The directory the Send window process runs in: `$APPDIR/usr` under an
/// AppImage (Linux), else the tray's own. Pure.
pub fn ui_dir(appdir: Option<std::ffi::OsString>) -> Option<PathBuf> {
    let a = appdir.filter(|a| !a.is_empty())?;
    cfg!(target_os = "linux").then(|| PathBuf::from(a).join("usr"))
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

#[cfg(test)]
mod tests {
    /// The CLI says `online: null` when the daemon did not answer; the tray
    /// must not turn that into offline.
    #[test]
    fn a_device_whose_online_is_null_stays_unknown() {
        let v = serde_json::json!({"devices": [
            {"name": "a", "online": null},
            {"name": "b", "online": false},
            {"name": "c", "online": true},
            {"name": "d"}
        ]});
        let got: Vec<_> = super::parse_devices(&v).into_iter().map(|d| (d.name, d.online)).collect();
        assert_eq!(
            got,
            vec![("c".into(), Some(true)), ("a".into(), None), ("b".into(), Some(false)), ("d".into(), None)]
        );
    }

    #[test]
    fn a_window_that_failed_is_said_with_its_panic() {
        use super::window_ended_line;
        assert_eq!(window_ended_line(true, None), None, "a window closed normally says nothing");
        assert_eq!(window_ended_line(true, Some("stale")), None);
        assert_eq!(window_ended_line(false, None).unwrap(), "It stopped after an error. Open it again from the menu.");
        assert_eq!(
            window_ended_line(false, Some("index out of bounds at popover/src/window.rs:1400\n")).unwrap(),
            "It stopped after an error (index out of bounds at popover/src/window.rs:1400). Open it again from the menu."
        );
    }

    /// One decision opens the window: open_or_focus. No other path starts a
    /// window process (`--window`) or replaces the one running.
    #[test]
    fn only_open_or_focus_starts_the_window() {
        let mut prod = String::new();
        for (name, text) in [("app.rs", include_str!("app.rs")), ("main.rs", include_str!("main.rs")), ("native.rs", include_str!("native.rs")), ("linux.rs", include_str!("linux.rs"))] {
            let cut = text.find("#[cfg(test)]\nmod tests").map_or(text, |i| &text[..i]);
            prod.push_str(&format!("// {name}\n{cut}"));
        }
        let code: Vec<&str> = prod.lines().map(|l| l.split("//").next().unwrap_or_default()).collect();
        let count = |n: &str| code.iter().filter(|l| l.contains(n)).count();
        assert_eq!(count("open_or_focus("), 2, "its definition and the one caller, open_window");
        assert_eq!(count("window_args("), 2, "its definition and open_window");
        assert_eq!(count("\"--window\""), 1, "only window_args names the window");
        assert_eq!(count("self.window = Some"), 0, "the window slot is filled by open_or_focus only");
    }

    /// Opening the window while it runs brings that same window (the same
    /// process, with whatever it holds) to the front on the new route; it
    /// is never killed and started again.
    #[cfg(unix)]
    #[test]
    fn opening_again_focuses_the_live_window_on_the_route() {
        use super::open_or_focus;
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("tl-tray-reopen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // SAFETY: this test alone reads the state directory.
        unsafe { std::env::set_var("TUNLION_DESKTOP_STATE", &dir) };
        let exe = dir.join("window");
        std::fs::write(&exe, "#!/bin/sh\nexec sleep 60\n").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut slot = None;
        assert!(!open_or_focus(&mut slot, &exe, &[], "").unwrap(), "none running: started");
        let first = slot.as_ref().unwrap().id();
        assert!(open_or_focus(&mut slot, &exe, &[], "device=dovm").unwrap(), "running: focused");
        assert_eq!(slot.as_mut().unwrap().try_wait().unwrap(), None, "the window still runs");
        assert_eq!(slot.as_ref().unwrap().id(), first, "the same window, not a new one");
        let req = tunlion_desktop_common::state_file(tunlion_desktop_common::WINDOW_ROUTE_REQUEST);
        assert_eq!(std::fs::read_to_string(&req).unwrap(), "device=dovm", "asked to show the route");
        // One that ended is started again, and an old request is not its.
        let mut w = slot.take().unwrap();
        let _ = w.kill();
        let _ = w.wait();
        slot = Some(w);
        assert!(!open_or_focus(&mut slot, &exe, &[], "").unwrap());
        assert_ne!(slot.as_ref().unwrap().id(), first);
        assert!(!req.exists());
        let mut w = slot.take().unwrap();
        let _ = w.kill();
        let _ = w.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::{popover_args, ui_dir, view_request};
    use crate::model::View;

    #[test]
    fn only_a_popover_this_tray_started_can_answer() {
        use super::from_our_popover;
        assert!(from_our_popover(1, 1));
        assert!(from_our_popover(2, 3), "a popover closed since still counts");
        assert!(!from_our_popover(0, 3), "no reader of ours");
        assert!(!from_our_popover(4, 3), "never started");
        assert!(!from_our_popover(1, 0));
    }

    #[test]
    fn the_popover_gets_the_ask_the_point_and_the_name() {
        assert_eq!(popover_args(Some(7), Some((900, 40)), Some("dvps")), ["--ask", "7", "--at", "900,40", "--me", "dvps"]);
        assert!(popover_args(None, None, Some("")).is_empty());
    }

    #[test]
    fn the_popover_can_ask_only_for_a_screen_send_or_code() {
        assert_eq!(view_request("window asks\n"), Some(View::Window("asks".into())));
        assert_eq!(view_request("window device=studio"), Some(View::Window("device=studio".into())));
        assert_eq!(view_request("window device=group:t:ci,lab"), Some(View::Window("device=group:t:ci,lab".into())));
        assert_eq!(view_request("window"), Some(View::Window(String::new())));
        assert_eq!(view_request("window ask=7"), Some(View::Window("ask=7".into())));
        assert_eq!(super::window_args("device=studio", Some("mac")), ["--window", "--route", "device=studio", "--me", "mac"]);
        assert_eq!(super::window_args("", None), ["--window"]);
        assert_eq!(view_request("window a#k=x&y"), Some(View::Window("ak=xy".into())));
        assert_eq!(view_request("send"), Some(View::Send));
        assert_eq!(view_request("code"), Some(View::Code));
        assert_eq!(view_request("quit"), None);
        assert_eq!(view_request(""), None);
    }

    #[test]
    fn under_an_appimage_the_window_runs_in_appdir_usr() {
        let d = ui_dir(Some("/tmp/.mount_tunXYZ".into()));
        if cfg!(target_os = "linux") {
            assert_eq!(d, Some(std::path::PathBuf::from("/tmp/.mount_tunXYZ/usr")));
        } else {
            assert_eq!(d, None);
        }
        assert_eq!(ui_dir(None), None);
        assert_eq!(ui_dir(Some("".into())), None);
    }
}
