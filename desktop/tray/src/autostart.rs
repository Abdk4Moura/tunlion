//! Start at login, on by default with one opt-out. It is set up once, on the
//! first run; after that the menu's check item is the person's choice.
//!
//! What the login item runs:
//! - macOS: a LaunchAgent, labelled LABEL, that runs the tray's helper app
//!   directly (common::tray_exe), so the tray starts as the main executable
//!   of its own bundle.
//! - Windows and Linux: the app's main binary with `--tray`. On an AppImage,
//!   whose mount path changes on every run, it runs the AppImage file itself.

use tunlion_desktop_common as common;

/// The login item's name: the LaunchAgent label on macOS (the file is
/// ~/Library/LaunchAgents/LABEL.plist), reverse DNS so it cannot be taken
/// for the CLI's own agent (`autumated.tunlion`).
#[cfg(target_os = "macos")]
pub const LABEL: &str = "com.autumated.tunlion.desktop";
#[cfg(not(target_os = "macos"))]
pub const LABEL: &str = "tunlion";

/// The label versions before this one used on macOS.
#[cfg(target_os = "macos")]
const OLD_LABEL: &str = "tunlion";

fn launcher() -> Option<auto_launch::AutoLaunch> {
    let mut b = auto_launch::AutoLaunchBuilder::new();
    #[cfg(target_os = "macos")]
    {
        let tray = common::tray_exe();
        // No arguments: the tray needs none.
        b.set_app_name(LABEL).set_app_path(tray.to_str()?).set_use_launch_agent(true);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let path = if common::is_appimage() {
            std::env::var("APPIMAGE").ok()?
        } else {
            common::ui_exe().to_str()?.to_string()
        };
        b.set_app_name(LABEL).set_app_path(&path).set_args(&["--tray"]);
    }
    b.build().ok()
}

/// macOS: the LaunchAgent the older label left behind, if it is ours: it
/// runs this app's tunlion-desktop. Anything else under that name is left
/// alone.
#[cfg(target_os = "macos")]
fn old_agent() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME")?;
    let p = std::path::Path::new(&home).join("Library/LaunchAgents").join(format!("{OLD_LABEL}.plist"));
    let body = std::fs::read_to_string(&p).ok()?;
    is_our_old_agent(&body).then_some(p)
}

/// The old agent's plist runs `.../tunlion-desktop --tray`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn is_our_old_agent(plist: &str) -> bool {
    plist.contains("<string>tunlion</string>") && plist.contains("/tunlion-desktop</string>") && plist.contains("<string>--tray</string>")
}

/// Turn it on the first time; report the current state (None if the
/// platform refused to say).
pub fn init() -> Option<bool> {
    let l = launcher()?;
    let mut p = common::prefs();
    // An upgrade from the old macOS label: the person's choice carries over
    // to the new agent, and the old file goes.
    #[cfg(target_os = "macos")]
    if let Some(old) = old_agent() {
        let enabled = l.enable().is_ok();
        crate::app::log(&format!("autostart: replacing the old LaunchAgent {} with {LABEL} ({})", old.display(), if enabled { "done" } else { "failed" }));
        if enabled {
            let _ = std::fs::remove_file(&old);
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_old_launch_agent_is_replaced() {
        // What auto-launch 0.5 wrote for the old label.
        let ours = "<plist version=\"1.0\">\n  <dict>\n  <key>Label</key>\n  <string>tunlion</string>\n  <key>ProgramArguments</key>\n  <array><string>/Users/me/Applications/tunlion.app/Contents/MacOS/tunlion-desktop</string><string>--tray</string></array>\n  <key>RunAtLoad</key>\n  <true/>\n  </dict>\n</plist>";
        assert!(is_our_old_agent(ours));
        let other = ours.replace("tunlion-desktop", "something-else");
        assert!(!is_our_old_agent(&other));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn the_macos_label_is_reverse_dns_and_not_the_clis() {
        assert_eq!(LABEL, "com.autumated.tunlion.desktop");
        assert_ne!(LABEL, "autumated.tunlion");
    }
}
