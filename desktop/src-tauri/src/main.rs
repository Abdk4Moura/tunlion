//! tunlion-desktop, the window process. It runs only while one of its windows
//! is open, holds at most one webview, and exits when that window closes.
//!
//! The views:
//! - `tray`: the popover body (frontend tray.html). On Linux it is a small
//!   normal window.
//! - `window`: the dashboard, loaded from the 127.0.0.1 page itself, with NO
//!   IPC granted to that origin.
//! - `send` and `code`: small local windows (desktop/ui).
//!
//! The same binary is also:
//! - the launcher (no arguments), which starts the tray if it is not running
//!   and opens the window;
//! - `--tray`, the login item, which starts the tray only;
//! - `--cli ARGS`, which runs the bundled tunlion (the AppImage shim);
//! - `--check-update`, which checks for an update with no window.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod dash;
mod send;

use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
use tunlion_desktop_common as common;

#[derive(Debug, Clone, PartialEq)]
enum View {
    /// `ask`: the ask a notification was clicked for, focused in the popover.
    Tray { at: Option<(i32, i32)>, ask: Option<u64> },
    Window(String),
    Send(Option<String>),
    Code,
}

fn parse_view(args: &[String]) -> Option<View> {
    let get = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    if let Some(f) = get("--send") {
        return Some(View::Send(Some(f)));
    }
    let at = get("--at").and_then(|s| {
        let (x, y) = s.split_once(',')?;
        Some((x.parse().ok()?, y.parse().ok()?))
    });
    match get("--view").as_deref() {
        Some("tray") => Some(View::Tray { at, ask: get("--ask").and_then(|s| s.parse().ok()) }),
        Some("window") => Some(View::Window(get("--route").unwrap_or_default())),
        Some("send") => Some(View::Send(None)),
        Some("code") => Some(View::Code),
        _ => None,
    }
}

/// The route goes into the URL fragment, so it may hold only what the
/// dashboard's own routes hold.
fn clean_route(r: &str) -> String {
    r.chars().filter(|c| c.is_ascii_alphanumeric() || "=-_.%".contains(*c)).take(80).collect()
}

struct St {
    /// Shared, so an API call holds the lock only to clone it: a slow call
    /// never blocks the main thread replacing the window.
    dash: Mutex<Option<Arc<dash::Dash>>>,
    send: send::Shared,
    /// True while one view replaces another, so the moment with no window
    /// does not end the app.
    switching: Mutex<bool>,
}

/// Defines the transport the tray page uses (frontend api.js) and the
/// shell hooks (Tray.jsx). Only local windows get it.
const INIT: &str = r#"
(() => {
  const inv = (c, a) => window.__TAURI_INTERNALS__.invoke(c, a || {});
  window.__TUNLION_TRANSPORT__ = async (method, path, body) => {
    try { return await inv('api', { method, path, body: body === undefined ? null : body }); }
    catch (e) { return { ok: false, status: 0, json: { ok: false, error: String(e) } }; }
  };
  window.__TUNLION_SHELL__ = {
    openWindow: (route) => inv('open_window', { route: route || '' }),
    quit: () => inv('quit_app'),
  };
  window.__TUNLION_DESKTOP__ = { invoke: inv };
})();
"#;

/// The no-tray hint, shown inside the window (never a dialog) when the
/// desktop has no tray host. Injected only then, with a dismiss button.
const HINT: &str = r#"
document.addEventListener('DOMContentLoaded', () => {
  const b = document.createElement('div');
  b.setAttribute('role', 'note');
  b.setAttribute('data-testid', 'no-tray-hint');
  b.style.cssText = 'position:sticky;top:0;z-index:9;display:flex;gap:8px;align-items:flex-start;padding:8px 12px;font:12.5px/1.4 system-ui,sans-serif;background:#efede6;color:#1d1c1a;border-bottom:1px solid #dedad0';
  const t = document.createElement('span');
  t.textContent = 'This desktop shows no tray icons, so tunlion lives in this window and tells you about new asks. For an icon in the top bar, turn on the AppIndicator extension.';
  const x = document.createElement('button');
  x.textContent = 'OK';
  x.style.cssText = 'margin-left:auto;font:inherit;border:1px solid #dedad0;border-radius:6px;background:#fff;padding:2px 10px;cursor:pointer';
  x.onclick = () => b.remove();
  b.append(t, x);
  document.body.prepend(b);
});
"#;

#[tauri::command]
async fn api(app: AppHandle, method: String, path: String, body: Option<Value>) -> Result<Value, String> {
    if !dash::allowed(&method, &path) {
        return Ok(json!({ "ok": false, "status": 403, "json": { "ok": false, "error": "not allowed" } }));
    }
    tauri::async_runtime::spawn_blocking(move || {
        // The lock is held only to clone the handle.
        let d = app.state::<St>().dash.lock().unwrap().clone();
        let Some(d) = d else {
            return json!({ "ok": false, "status": 503, "json": { "ok": false, "error": "The local page is not running. Close this window and open it again." } });
        };
        if let Err(e) = d.sign_in() {
            return json!({ "ok": false, "status": 503, "json": { "ok": false, "error": e } });
        }
        let body = body.filter(|b| !b.is_null()).map(|b| b.to_string());
        match d.http(&method, &path, body.as_deref()) {
            Ok((status, _, bytes)) => json!({
                "ok": (200..300).contains(&status),
                "status": status,
                "json": serde_json::from_slice::<Value>(&bytes).ok(),
            }),
            Err(e) => json!({ "ok": false, "status": 0, "json": { "ok": false, "error": e } }),
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn open_window(app: AppHandle, route: String) {
    let a = app.clone();
    let _ = app.run_on_main_thread(move || show(&a, View::Window(clean_route(&route))));
}

#[tauri::command]
fn quit_app(app: AppHandle) {
    let _ = common::write_atomic(&common::state_file(common::QUIT_REQUEST), b"quit");
    app.exit(0);
}

#[tauri::command]
async fn devices() -> Value {
    tauri::async_runtime::spawn_blocking(|| {
        common::run_json(&["devices", "--json"], std::time::Duration::from_secs(10)).unwrap_or(Value::Null)
    })
    .await
    .unwrap_or(Value::Null)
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

/// The Make a code window says when a code waits on someone, so the tray
/// icon pulses.
#[tauri::command]
fn set_busy(on: bool) {
    let p = common::state_file(common::BUSY);
    if on {
        let _ = common::write_atomic(&p, b"code");
    } else {
        let _ = std::fs::remove_file(p);
    }
}

#[tauri::command]
fn close_me(window: tauri::WebviewWindow) {
    let _ = window.destroy();
}

const LABELS: [&str; 4] = ["tray", "main", "send", "code"];

/// Replace whatever window is open with `v`. At most one webview exists: the
/// old one is destroyed first, and the old dashboard child with it.
fn show(app: &AppHandle, v: View) {
    show_as(app, v, false)
}

/// `webview`: the tray already chose a window (the browser setting is off,
/// or the browser handoff is not safe here), so do not route to the browser.
fn show_as(app: &AppHandle, v: View, webview: bool) {
    if let View::Window(route) = &v {
        if common::browser_mode() && !webview {
            // Browser mode: the tray opens the dashboard in the browser, and
            // this process closes what it shows, so no webview stays.
            to_browser(route);
            for l in LABELS {
                if let Some(w) = app.get_webview_window(l) {
                    let _ = w.destroy();
                }
            }
            return;
        }
    }
    let st = app.state::<St>();
    *st.switching.lock().unwrap() = true;
    for l in LABELS {
        if let Some(w) = app.get_webview_window(l) {
            let _ = w.destroy();
        }
    }
    *st.dash.lock().unwrap() = None;
    common::log_to("ui.log", &format!("show: building {v:?}"));
    // On Windows, building a WebView2 window from inside an event-loop
    // callback (a single-instance handover, or anything posted with
    // run_on_main_thread) never returns. The window appears, but the call
    // blocks the event loop for good, so a later close request is never
    // handled (#866; CI ui.log showed "show: building Window" with no
    // "show: built" after it). Tauri's documented rule: create windows off
    // the event loop thread and let it dispatch. So on Windows the build
    // runs on its own thread.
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
            let r = build(&a, &v);
            finish(&a, r);
        });
    } else {
        // Elsewhere the build stays on this thread: on Linux the dashboard
        // child's death signal follows the thread that spawned it.
        let r = build(app, &v);
        finish(app, r);
    }
}

fn local<'a>(app: &'a AppHandle, label: &str, page: &str, title: &str, w: f64, h: f64) -> WebviewWindowBuilder<'a, tauri::Wry, AppHandle> {
    WebviewWindowBuilder::new(app, label, WebviewUrl::App(page.into()))
        .title(title)
        .inner_size(w, h)
        .initialization_script(INIT)
        .on_navigation(|u| u.scheme() == "tauri" || u.host_str() == Some("tauri.localhost") || u.scheme() == "http" && u.host_str() == Some("tauri.localhost"))
}

fn build(app: &AppHandle, v: &View) -> Result<(), String> {
    match v {
        View::Tray { at, ask } => {
            *app.state::<St>().dash.lock().unwrap() = Some(Arc::new(dash::start()?));
            let popover = !cfg!(target_os = "linux");
            let mut b = local(app, "tray", "tray.html", "tunlion", 340.0, 640.0).resizable(false).focused(true);
            if no_tray_now() {
                b = b.initialization_script(HINT);
            }
            if let Some(id) = ask {
                // A number only, so nothing but an id reaches the page.
                b = b.initialization_script(format!("window.__TUNLION_FOCUS_ASK__ = {id};"));
            }
            if popover {
                b = b.decorations(false).always_on_top(true).skip_taskbar(true).visible(false);
            }
            let w = b.build().map_err(|e| e.to_string())?;
            if let Some((x, y)) = at {
                place_popover(&w, *x, *y);
            }
            let _ = w.show();
            let _ = w.set_focus();
        }
        View::Window(route) => {
            let d = dash::start()?;
            let url = d.take_url(route).ok_or("no link")?;
            let port = d.port;
            *app.state::<St>().dash.lock().unwrap() = Some(Arc::new(d));
            let url: tauri::Url = url.parse().map_err(|_| "bad link".to_string())?;
            let b = WebviewWindowBuilder::new(app, "main", WebviewUrl::External(url));
            // WebView2 keeps visited URLs; the one-time link must not stay in
            // its history.
            #[cfg(windows)]
            let b = b.incognito(true);
            b.title("tunlion")
                .inner_size(1100.0, 760.0)
                .min_inner_size(720.0, 480.0)
                // The dashboard page stays on its own origin; anything else is
                // refused rather than opened inside the app.
                .on_navigation(move |u| u.scheme() == "http" && u.host_str() == Some("127.0.0.1") && u.port() == Some(port))
                .build()
                .map_err(|e| e.to_string())?;
        }
        View::Send(file) => {
            let page = match file {
                Some(f) => format!("send.html#file={}", pct(f)),
                None => "send.html".into(),
            };
            local(app, "send", &page, "Send a file", 420.0, 520.0).resizable(false).build().map_err(|e| e.to_string())?;
        }
        View::Code => {
            *app.state::<St>().dash.lock().unwrap() = Some(Arc::new(dash::start()?));
            local(app, "code", "code.html", "Make a code to share", 420.0, 600.0).resizable(false).build().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_./".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// Put the popover next to the icon (`x`,`y` in physical pixels, from the
/// tray), kept inside the monitor it is on.
fn place_popover(w: &tauri::WebviewWindow, x: i32, y: i32) {
    let size = w.outer_size().unwrap_or(tauri::PhysicalSize::new(340, 640));
    let (pw, ph) = (size.width as i32, size.height as i32);
    let mon = w.monitor_from_point(x as f64, y as f64).ok().flatten().or_else(|| w.primary_monitor().ok().flatten());
    let (mx, my, mw, mh) = mon
        .map(|m| (m.position().x, m.position().y, m.size().width as i32, m.size().height as i32))
        .unwrap_or((0, 0, 1920, 1080));
    let mut px = x - pw / 2;
    // A taskbar at the bottom puts the icon low: open upwards.
    let mut py = if y > my + mh / 2 { y - ph - 8 } else { y + 6 };
    px = px.clamp(mx + 4, (mx + mw - pw - 4).max(mx));
    py = py.clamp(my + 4, (my + mh - ph - 4).max(my));
    let _ = w.set_position(tauri::PhysicalPosition::new(px, py));
}

/// Ask the tray to open the dashboard in the browser, on `route`. The tray
/// owns that dashboard child; this writes only the screen name, never a link.
fn to_browser(route: &str) {
    let _ = common::write_atomic(&common::state_file(common::OPEN_BROWSER_REQUEST), clean_route(route).as_bytes());
}

fn first_close(app: &AppHandle, label: &str) -> bool {
    if label != "main" {
        return false;
    }
    let shared: common::Shared = common::read_json(&common::state_file("state.json")).unwrap_or_default();
    let mut p = common::prefs();
    if p.first_close_seen || shared.mode == "stopped" || shared.mode.is_empty() || shared.no_tray {
        return false;
    }
    p.first_close_seen = true;
    common::save_prefs(&p);
    let title = "tunlion is still running";
    let body = format!("Find it {}. Quit from there.", common::icon_where());
    let a = app.clone();
    if notifications_available() {
        // The design's note is a system notification, not a dialog. Hide the
        // window at once; keep the process a moment so the notification is
        // handed over before it exits.
        use tauri_plugin_notification::NotificationExt;
        if app.notification().builder().title(title).body(&body).show().is_ok() {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.hide();
            }
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(1500));
                let b = a.clone();
                let _ = a.run_on_main_thread(move || {
                    if let Some(w) = b.get_webview_window("main") {
                        let _ = w.destroy();
                    }
                });
            });
            return true;
        }
    }
    // No notification service: the same words in a dialog.
    app.dialog().message(body).title(title).kind(MessageDialogKind::Info).show(move |_| {
        if let Some(w) = a.get_webview_window("main") {
            let _ = w.destroy();
        }
    });
    true
}

/// Is there a desktop notification service? On Linux that is a server on
/// org.freedesktop.Notifications (asked, or D-Bus activated, through gdbus).
/// Windows and macOS always have one.
fn notifications_available() -> bool {
    if !cfg!(target_os = "linux") {
        return true;
    }
    std::process::Command::new("gdbus")
        .args([
            "call", "--session", "--dest", "org.freedesktop.Notifications",
            "--object-path", "/org/freedesktop/Notifications",
            "--method", "org.freedesktop.Notifications.GetServerInformation",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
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
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_notification::init())
        .build(ctx)
        .expect("tauri");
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

fn no_tray_now() -> bool {
    common::read_json::<common::Shared>(&common::state_file("state.json")).unwrap_or_default().no_tray
}

/// Close when the tray asks (UI_CLOSE_REQUEST): a normal exit, so the
/// dashboard child ends through Drop and a pending code is cancelled.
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
            // runs), end the dashboard child here and leave anyway.
            std::thread::sleep(std::time::Duration::from_secs(5));
            common::log_to("ui.log", "event loop did not exit in 5 s; leaving directly");
            if let Some(st) = app.try_state::<St>() {
                *st.dash.lock().unwrap() = None;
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
    let view = match parse_view(&args) {
        Some(v) => v,
        None => {
            // The launcher: the person opened the app.
            let shared: common::Shared = common::read_json(&common::state_file("state.json")).unwrap_or_default();
            let want = if shared.no_tray { "tray" } else { "window" };
            if !common::tray_running() {
                become_tray(Some(want));
            }
            if shared.no_tray { View::Tray { at: None, ask: None } } else { View::Window(String::new()) }
        }
    };
    if let View::Window(route) = &view {
        if common::browser_mode() && !args.iter().any(|a| a == "--webview") {
            if !common::tray_running() {
                become_tray(Some("window"));
            }
            to_browser(route);
            return;
        }
    }
    // Held while this window process runs, so the tray can tell (ui.lock).
    let _ = std::fs::create_dir_all(common::state_dir());
    let ui_lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(common::state_file("ui.lock")).ok();
    if let Some(f) = &ui_lock {
        let _ = f.try_lock();
    }
    let first = view.clone();
    let force_webview = args.iter().any(|a| a == "--webview");
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, argv, _| {
            // A second launch hands its view to this process.
            let v = parse_view(&argv.iter().skip(1).cloned().collect::<Vec<_>>()).unwrap_or(View::Window(String::new()));
            let webview = argv.iter().any(|a| a == "--webview");
            // The callback runs inside the single-instance plugin's own
            // message handling. Building a WebView2 window right there
            // nests a window and its webview inside that handler. So the
            // view is posted to the event loop and built from there.
            // TUNLION_DESKTOP_SI_INLINE keeps the old inline call: the
            // weight harness uses it to show the difference (#866).
            if std::env::var_os("TUNLION_DESKTOP_SI_INLINE").is_some() {
                common::log_to("ui.log", "single-instance: showing inline");
                show_as(app, v, webview);
            } else {
                let a = app.clone();
                let _ = app.run_on_main_thread(move || show_as(&a, v, webview));
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .manage(St { dash: Mutex::new(None), send: Arc::new(Mutex::new(None)), switching: Mutex::new(false) })
        .invoke_handler(tauri::generate_handler![
            api, open_window, quit_app, devices, pick_file, send_file, send_status, cancel_send, set_busy, close_me
        ])
        .on_window_event(|w, e| match e {
            WindowEvent::CloseRequested { api, .. } => {
                if first_close(w.app_handle(), w.label()) {
                    api.prevent_close();
                }
            }
            // The popover closes when it loses focus, as a popover does.
            // (TUNLION_DESKTOP_POPOVER_STAYS keeps it for the weight harness,
            // where a CI desktop gives the new window no focus at all.)
            WindowEvent::Focused(false)
                if w.label() == "tray" && !cfg!(target_os = "linux") && std::env::var_os("TUNLION_DESKTOP_POPOVER_STAYS").is_none() =>
            {
                let _ = w.destroy();
            }
            _ => {}
        })
        .setup(move |app| {
            let h = app.handle().clone();
            watch_close(h.clone());
            show_as(&h, first, force_webview);
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("tauri");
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
            *app.state::<St>().dash.lock().unwrap() = None;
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

    fn v(a: &[&str]) -> Option<View> {
        parse_view(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn views_parse() {
        assert_eq!(v(&["--view", "tray", "--at", "10,20"]), Some(View::Tray { at: Some((10, 20)), ask: None }));
        assert_eq!(v(&["--view", "tray", "--ask", "7"]), Some(View::Tray { at: None, ask: Some(7) }));
        assert_eq!(v(&["--view", "tray", "--ask", "7;alert(1)"]), Some(View::Tray { at: None, ask: None }));
        assert_eq!(v(&["--view", "window", "--route", "asks"]), Some(View::Window("asks".into())));
        assert_eq!(v(&["--send", "/tmp/a b"]), Some(View::Send(Some("/tmp/a b".into()))));
        assert_eq!(v(&[]), None);
    }

    #[test]
    fn routes_cannot_smuggle_a_secret_or_a_second_fragment() {
        assert_eq!(clean_route("device=web-vps"), "device=web-vps");
        assert_eq!(clean_route("asks&k=00"), "asksk=00");
        assert_eq!(clean_route("a#b"), "ab");
    }
}
