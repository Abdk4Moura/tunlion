//! tunlion-desktop, the window process for Send. It runs only while the
//! Send window is open, holds at most one webview, and exits when that
//! window closes. The app's window and popover are native
//! (`tunlion-popover`), started by the tray.
//!
//! The same binary is also:
//! - the launcher (no arguments), which starts the tray if it is not running
//!   and asks it to open the native window;
//! - `--tray`, the login item, which starts the tray only;
//! - `--cli ARGS`, which runs the bundled tunlion (the AppImage shim);
//! - `--check-update`, which checks for an update with no window.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod send;

use serde_json::Value;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
use tunlion_desktop_common as common;

/// The one view: Send, with a file already picked or not.
fn parse_send(args: &[String]) -> Option<Option<String>> {
    let get = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    if let Some(f) = get("--send") {
        return Some(Some(f));
    }
    (get("--view").as_deref() == Some("send")).then_some(None)
}

struct St {
    send: send::Shared,
    /// True while one Send window replaces another, so the moment with no
    /// window does not end the app.
    switching: Mutex<bool>,
}

/// Defines the hook the Send page calls (desktop/ui/send.js).
const INIT: &str = r#"
(() => {
  const inv = (c, a) => window.__TAURI_INTERNALS__.invoke(c, a || {});
  window.__TUNLION_DESKTOP__ = { invoke: inv };
})();
"#;

#[tauri::command]
async fn devices() -> Value {
    tauri::async_runtime::spawn_blocking(|| {
        // The list, or why there is none, in the CLI's failure shape: a
        // read that did not answer is never shown as "no devices".
        let failed = |why: &str| serde_json::json!({ "ok": false, "error": { "message": why } });
        match common::run_json(&["devices", "--json"], std::time::Duration::from_secs(10)) {
            common::DaemonReply::Answered(v) => v,
            common::DaemonReply::Refused(why) => failed(&why),
            common::DaemonReply::NoAnswer(n) => failed(n.sentence()),
        }
    })
    .await
    .unwrap_or_else(|_| serde_json::json!({ "ok": false, "error": { "message": common::NoAnswer::Mismatch.sentence() } }))
}

#[tauri::command]
async fn pick_file(app: AppHandle) -> Option<String> {
    tauri::async_runtime::spawn_blocking(move || {
        app.dialog().file().set_title("Send a file").blocking_pick_file()?.into_path().ok().map(|p| p.display().to_string())
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
fn send_file(app: AppHandle, path: String, to: String) -> Result<(), String> {
    send::start(&app.state::<St>().send, &path, &to)
}

#[tauri::command]
fn send_status(app: AppHandle) -> Value {
    send::status(&app.state::<St>().send)
}

#[tauri::command]
fn cancel_send(app: AppHandle) {
    send::cancel(&app.state::<St>().send);
}

/// Replace the Send window that is open with a new one on `file` (a second
/// launch hands its file over here).
fn show(app: &AppHandle, file: Option<String>) {
    let st = app.state::<St>();
    *st.switching.lock().unwrap() = true;
    for (_, w) in app.webview_windows() {
        let _ = w.destroy();
    }
    common::log_to("ui.log", "show: building Send");
    // On Windows, building a WebView2 window from inside an event-loop
    // callback (a single-instance handover, or anything posted with
    // run_on_main_thread) never returns, so a later close request is never
    // handled (#866). Tauri's documented rule: create windows off the event
    // loop thread and let it dispatch. So on Windows the build runs on its
    // own thread.
    let finish = |app: &AppHandle, r: Result<(), String>| {
        common::log_to("ui.log", &format!("show: built ({})", if r.is_ok() { "ok" } else { "error" }));
        *app.state::<St>().switching.lock().unwrap() = false;
        if let Err(e) = r {
            let a = app.clone();
            app.dialog().message(e).title("tunlion").kind(MessageDialogKind::Error).show(move |_| a.exit(1));
        }
    };
    if cfg!(windows) {
        let a = app.clone();
        std::thread::spawn(move || {
            let r = build(&a, file.as_deref());
            finish(&a, r);
        });
    } else {
        let r = build(app, file.as_deref());
        finish(app, r);
    }
}

fn build(app: &AppHandle, file: Option<&str>) -> Result<(), String> {
    let page = match file {
        Some(f) => format!("send.html#file={}", pct(f)),
        None => "send.html".into(),
    };
    // A new label each time: the window being replaced may not be gone
    // yet, and a label in use cannot be built again.
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let label = format!("send-{}", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    WebviewWindowBuilder::new(app, &label, WebviewUrl::App(page.into()))
        .title("Send a file")
        .inner_size(420.0, 520.0)
        .resizable(false)
        .initialization_script(INIT)
        .on_navigation(|u| u.scheme() == "tauri" || u.host_str() == Some("tauri.localhost"))
        .build()
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// macOS: the Dock policy for this process (common::shows_in_dock).
#[cfg(target_os = "macos")]
fn dock_policy(role: common::Role) -> tauri::ActivationPolicy {
    if common::shows_in_dock(role) { tauri::ActivationPolicy::Regular } else { tauri::ActivationPolicy::Accessory }
}

fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_./".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// Start the tray if it is not running, then turn this process into it
/// (unix) or leave it running (Windows). On an AppImage the process must
/// stay alive, or the image unmounts under the tray. So on unix the
/// launcher execs into the tray instead of spawning it.
///
/// macOS is the exception: the tray is the main executable of its own helper
/// app (common::TRAY_HELPER), and is started as a process of its own. An
/// exec would keep this process's identity (the main app, launched by
/// LaunchServices as tunlion-desktop) under a different executable, and on
/// macOS 26 the menu bar then refuses the tray's status item. Its own
/// process group keeps it alive when this process exits, even under launchd.
fn become_tray(open: Option<&str>) -> ! {
    let mut c = std::process::Command::new(common::tray_exe());
    if let Some(v) = open {
        c.args(["--open", v]);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        match c.spawn() {
            Ok(_) => std::process::exit(0),
            Err(e) => {
                eprintln!("tunlion: could not start the tray: {e}");
                std::process::exit(1);
            }
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::process::CommandExt;
        let e = c.exec();
        eprintln!("tunlion: could not start the tray: {e}");
        std::process::exit(1);
    }
    #[cfg(not(unix))]
    {
        common::no_window(&mut c);
        let _ = c.spawn();
        std::process::exit(0);
    }
}

fn run_cli_passthrough(args: &[String]) -> ! {
    let mut c = std::process::Command::new(common::cli_exe());
    c.args(args);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let e = c.exec();
        eprintln!("tunlion: {e}");
        std::process::exit(127);
    }
    #[cfg(not(unix))]
    std::process::exit(c.status().ok().and_then(|s| s.code()).unwrap_or(127));
}

/// The updater, run by the tray (`--check-update`, at start and daily, or
/// from "Check for updates" with `--manual`). It creates no window.
/// 1. Check the manifest. Nothing new: done (a manual check says so).
/// 2. Download, and verify the minisign signature (the plugin does).
/// 3. Ask the tray to step aside: it closes the window, stops the daemon it
///    started, and exits, so no file of the app is running. Windows cannot
///    replace running files.
/// 4. Install. On Windows the NSIS installer takes over and starts the app
///    again when done. Elsewhere this process starts the tray again.
fn check_update(manual: bool) {
    // Started again by the installer after an update: bring the tray back.
    let marker = common::state_file(common::RESTART_TRAY_MARKER);
    if marker.exists() {
        let _ = std::fs::remove_file(&marker);
        common::log_to("updater.log", "relaunched after an update; starting the tray");
        if !common::tray_running() {
            let mut c = std::process::Command::new(common::launcher());
            common::no_window(&mut c);
            let _ = c.arg("--tray").spawn();
        }
        return;
    }
    if !common::updates_apply_here() {
        common::log_to("updater.log", "not checking: a .deb or .rpm is updated by its package manager");
        return;
    }
    let mut p = common::prefs();
    p.last_update_check = common::now_secs();
    common::save_prefs(&p);
    let ctx = tauri::generate_context!();
    #[allow(unused_mut)]
    let mut app = tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_notification::init())
        .build(ctx)
        .expect("tauri");
    // No window, so no Dock tile.
    #[cfg(target_os = "macos")]
    app.set_activation_policy(dock_policy(common::Role::Updater));
    let h = app.handle().clone();
    tauri::async_runtime::spawn(async move {
        use tauri_plugin_notification::NotificationExt;
        use tauri_plugin_updater::UpdaterExt;
        let say = |body: &str| {
            let _ = h.notification().builder().title("tunlion").body(body).show();
        };
        let ulog = |l: &str| common::log_to("updater.log", l);
        ulog(&format!("checking (running {}, manual {manual})", env!("CARGO_PKG_VERSION")));
        let update = match h.updater() {
            Ok(u) => u.check().await,
            Err(e) => Err(e),
        };
        match update {
            Ok(Some(update)) => {
                ulog(&format!("found {}", update.version));
                let bytes = match update.download(|_, _| {}, || {}).await {
                    Ok(b) => b,
                    Err(e) => {
                        ulog(&format!("download failed: {e}"));
                        if manual {
                            say("The update did not download. Try again later.");
                        }
                        h.exit(1);
                        return;
                    }
                };
                say(&format!("Updating tunlion to {}.", update.version));
                // Step 3: the tray steps aside and releases its lock.
                let _ = common::write_atomic(&common::state_file(common::RESTART_TRAY_MARKER), b"update");
                let _ = common::write_atomic(&common::state_file(common::PREPARE_UPDATE), b"update");
                for _ in 0..120 {
                    if !common::tray_running() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                let _ = std::fs::remove_file(common::state_file(common::PREPARE_UPDATE));
                ulog(&format!("tray stepped aside: {}", !common::tray_running()));
                let res = update.install(bytes);
                ulog(&format!("install: {res:?}"));
                let ok = res.is_ok();
                // Not reached on Windows after a successful install: the
                // installer replaces this process and relaunches the app.
                let _ = std::fs::remove_file(common::state_file(common::RESTART_TRAY_MARKER));
                let mut c = std::process::Command::new(common::launcher());
                common::no_window(&mut c);
                let _ = c.arg("--tray").spawn();
                if !ok {
                    say("The update could not be installed. tunlion keeps the version it had.");
                }
                h.exit(if ok { 0 } else { 1 });
            }
            Ok(None) => {
                ulog("up to date");
                if manual {
                    say(&format!("tunlion {} is up to date.", env!("CARGO_PKG_VERSION")));
                }
                h.exit(0);
            }
            Err(e) => {
                ulog(&format!("check failed: {e}"));
                if manual {
                    say("Could not reach the update server.");
                }
                h.exit(1);
            }
        }
    });
    app.run(|_, _| {});
}

/// Close when the tray asks (UI_CLOSE_REQUEST): a normal exit, so a send
/// in progress is ended.
/// When the event loop last ran a closure posted to it (ms since the epoch).
/// A heartbeat posts one every second; on a close request the log says how
/// long ago the loop last answered, which tells a busy or stuck loop from a
/// close path that does not work (#866).
static LOOP_LAST_ANSWER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn watch_close(app: AppHandle) {
    let req = common::state_file(common::UI_CLOSE_REQUEST);
    let _ = std::fs::remove_file(&req);
    let hb = app.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
        let _ = hb.run_on_main_thread(|| LOOP_LAST_ANSWER.store(now_ms(), std::sync::atomic::Ordering::Relaxed));
    });
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_millis(200));
        if req.exists() {
            let last = LOOP_LAST_ANSWER.load(std::sync::atomic::Ordering::Relaxed);
            common::log_to("ui.log", &format!(
                "event loop last answered {} ms before the close request",
                if last == 0 { -1 } else { now_ms().saturating_sub(last) as i64 }
            ));
            let _ = std::fs::remove_file(&req);
            common::log_to("ui.log", "close requested");
            // On the event loop's own thread: destroy the windows first (the
            // same path as a person closing the last window), then exit.
            let a = app.clone();
            let _ = app.run_on_main_thread(move || {
                common::log_to("ui.log", "close: on the event loop");
                let mut n = 0;
                for (_, w) in a.webview_windows() {
                    let _ = w.destroy();
                    n += 1;
                }
                common::log_to("ui.log", &format!("close: destroyed {n} window(s)"));
                a.exit(0);
            });
            // If the loop does not get there (seen on the first Windows CI
            // runs), end the send here and leave anyway.
            std::thread::sleep(std::time::Duration::from_secs(5));
            common::log_to("ui.log", "event loop did not exit in 5 s; leaving directly");
            if let Some(st) = app.try_state::<St>() {
                send::cancel(&st.send);
            }
            std::process::exit(0);
        }
    });
}

/// WebKitGTK's DMA-BUF renderer roughly doubles the web process's memory
/// for a small page (measured on the lease: 495 -> 364 MB RSS and 290 -> 168
/// MB PSS for the popover, under Xvfb with no GPU). It is also the usual cause
/// of blank windows on some drivers. Turn it off unless the person chose.
fn webkit_env() {
    #[cfg(target_os = "linux")]
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
        // SAFETY: called first thing in main, before any thread exists.
        unsafe { std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1") };
    }
}

fn main() {
    webkit_env();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--cli") => run_cli_passthrough(&args[1..]),
        Some("--version") => {
            println!("tunlion-desktop {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        Some("--tray") => {
            if common::tray_running() {
                return;
            }
            become_tray(None);
        }
        Some("--check-update") => return check_update(args.iter().any(|a| a == "--manual")),
        _ => {}
    }
    let Some(file) = parse_send(&args) else {
        // The launcher: the person opened the app. The tray opens the
        // native window (`tunlion-popover --window`).
        if !common::tray_running() {
            become_tray(Some("window"));
        }
        let _ = common::write_atomic(&common::state_file(common::OPEN_VIEW_REQUEST), b"window");
        return;
    };
    // Held while this window process runs, so the tray can tell (ui.lock).
    let _ = std::fs::create_dir_all(common::state_dir());
    let ui_lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(common::state_file("ui.lock")).ok();
    if let Some(f) = &ui_lock {
        let _ = f.try_lock();
    }
    #[allow(unused_mut)]
    let mut app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, argv, _| {
            // A second launch hands its file to this process, built from the
            // event loop rather than inside the plugin's own handler.
            let file = parse_send(&argv.iter().skip(1).cloned().collect::<Vec<_>>()).flatten();
            let a = app.clone();
            let _ = app.run_on_main_thread(move || show(&a, file));
        }))
        .plugin(tauri_plugin_dialog::init())
        .manage(St { send: Arc::new(Mutex::new(None)), switching: Mutex::new(false) })
        .invoke_handler(tauri::generate_handler![devices, pick_file, send_file, send_status, cancel_send])
        .setup(move |app| {
            let h = app.handle().clone();
            watch_close(h.clone());
            show(&h, file);
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("tauri");
    #[cfg(target_os = "macos")]
    app.set_activation_policy(dock_policy(common::Role::Send));
    app.run(move |app, e| match e {
        RunEvent::ExitRequested { code, api, .. } => {
            let switching = *app.state::<St>().switching.lock().unwrap();
            common::log_to("ui.log", &format!("exit requested (code {code:?}, switching {switching})"));
            if code.is_none() && switching {
                api.prevent_exit();
            }
        }
        RunEvent::Exit => {
            common::log_to("ui.log", "exit");
            send::cancel(&app.state::<St>().send);
            let _ = std::fs::remove_file(common::state_file(common::BUSY));
            let _ = &ui_lock;
        }
        _ => {}
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Option<Option<String>> {
        parse_send(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn only_send_opens_a_window_here() {
        assert_eq!(v(&["--send", "/tmp/a b"]), Some(Some("/tmp/a b".into())));
        assert_eq!(v(&["--view", "send"]), Some(None));
        assert_eq!(v(&["--view", "window"]), None);
        assert_eq!(v(&["--view", "tray"]), None);
        assert_eq!(v(&[]), None);
    }
}
