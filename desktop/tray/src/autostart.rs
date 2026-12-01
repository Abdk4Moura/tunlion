//! Start at login, on by default with one opt-out. It is set up once, on the
//! first run; after that the menu's check item is the person's choice.
//!
//! The login item runs the app's main binary with `--tray`. On an AppImage,
//! whose mount path changes on every run, it runs the AppImage file itself.

use tunlion_desktop_common as common;

fn launcher() -> Option<auto_launch::AutoLaunch> {
    let path = if common::is_appimage() {
        std::env::var("APPIMAGE").ok()?
    } else {
        common::ui_exe().to_str()?.to_string()
    };
    let mut b = auto_launch::AutoLaunchBuilder::new();
    b.set_app_name("tunlion").set_app_path(&path).set_args(&["--tray"]);
    #[cfg(target_os = "macos")]
    b.set_use_launch_agent(true);
    b.build().ok()
}

/// Turn it on the first time; report the current state (None if the
/// platform refused to say).
pub fn init() -> Option<bool> {
    let l = launcher()?;
    let mut p = common::prefs();
    if !p.autostart_initialized && std::env::var_os("TUNLION_DESKTOP_NO_AUTOSTART").is_none() {
        // Marked done only once it worked; a failure is retried next launch.
        if l.enable().is_ok() {
            p.autostart_initialized = true;
            common::save_prefs(&p);
        }
    }
    l.is_enabled().ok()
}

pub fn toggle() -> Option<bool> {
    let l = launcher()?;
    let on = l.is_enabled().unwrap_or(false);
    let _ = if on { l.disable() } else { l.enable() };
    l.is_enabled().ok()
}
