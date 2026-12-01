//! tunlion-tray: the part of tunlion desktop that is always running. It does
//! four things:
//! - shows the tray icon and the native menu;
//! - asks the CLI how things stand about every 5 s;
//! - starts the daemon or attaches to one;
//! - opens the window process on demand.
//!
//! It creates no webview, ever.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
mod autostart;
mod cmdline;
mod icon;
mod model;
mod notice;
mod notifier;
mod platform;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "windows", target_os = "macos"))]
mod native;

use std::sync::mpsc;
use std::time::Duration;
use tunlion_desktop_common as common;

pub enum Ev {
    Snap(model::Snapshot),
    Cmd(model::Cmd),
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version") {
        println!("tunlion-tray {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    // One tray per user. After an update, the old tray is still exiting when
    // the new one starts, so the new one waits for the lock.
    let tries = if args.iter().any(|a| a == "--restarted") { 40 } else { 1 };
    let mut lock = None;
    for _ in 0..tries {
        lock = common::take_tray_lock();
        if lock.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let Some(_lock) = lock else {
        return;
    };
    let _ = std::fs::remove_file(common::state_file(common::QUIT_REQUEST));
    // Requests left by a popover of an earlier run are never acted on.
    for f in [common::OPEN_VIEW_REQUEST, common::answer::ANSWER_REQUEST, common::answer::ANSWER_RESULT] {
        let _ = std::fs::remove_file(common::state_file(f));
    }
    app::log(&format!("tray {} starting; cli {}", env!("CARGO_PKG_VERSION"), common::cli_exe().display()));

    let (tx, rx) = mpsc::channel::<Ev>();
    let (poll_tx, poll_rx) = mpsc::channel::<()>();
    let mut core = app::Core::new(poll_tx);
    core.set_events(tx.clone());
    // `--open VIEW`: the launcher started this tray and wants a window, too.
    if let Some(i) = args.iter().position(|a| a == "--open") {
        match args.get(i + 1).map(String::as_str) {
            // No tray icon here: the tray view is the main window, a webview.
            Some("tray") => core.open_launcher_tray(),
            Some("send") => core.open(&model::View::Send),
            Some("code") => core.open(&model::View::Code),
            _ => core.open(&model::View::Window(String::new())),
        }
    }
    let ptx = tx.clone();
    std::thread::spawn(move || {
        let mut p = app::Poller::new();
        loop {
            if ptx.send(Ev::Snap(p.poll())).is_err() {
                break;
            }
            // Wait for the next period, or sooner when an action asked.
            match poll_rx.recv_timeout(app::POLL) {
                Ok(()) => {
                    // Let the action land, and fold a burst into one poll.
                    std::thread::sleep(Duration::from_millis(300));
                    while poll_rx.try_recv().is_ok() {}
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(_) => break,
            }
        }
    });
    #[cfg(target_os = "linux")]
    linux::run(core, rx, tx);
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    native::run(core, rx, tx);
}
