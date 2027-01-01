//! Start at login, on by default with one opt-out. It is set up once, on the
//! first run; after that the menu's check item is the person's choice.
//!
//! What the login item runs:
//! - macOS: a LaunchAgent, labelled LABEL, that runs the tray's helper app
//!   directly (common::tray_exe), so the tray starts as the main executable
//!   of its own bundle.
//! - Windows and Linux: the app's main binary with `--tray`. On an AppImage,
//!   whose mount path changes on every run, it runs the AppImage file itself.
//!
//! It follows the app: on every start, a login item that is on but runs
//! another copy (an old install, a moved app or AppImage) is written again
//! for the copy that is running (follow_the_app, needs_rewrite).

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
    let (program, args) = login_command()?;
    let mut b = auto_launch::AutoLaunchBuilder::new();
    b.set_app_name(LABEL).set_app_path(&program).set_args(args);
    // macOS: a LaunchAgent; no arguments, the tray needs none.
    #[cfg(target_os = "macos")]
    b.set_use_launch_agent(true);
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
    follow_the_app(&l);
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

/// The command line a login item records for `program` and `args`, as
/// auto-launch 0.5 writes it: the plist's ProgramArguments on macOS, the
/// Exec line on Linux and the Run value on Windows, read back as one line.
/// Pure.
pub fn wanted_command(program: &str, args: &[&str]) -> String {
    std::iter::once(program).chain(args.iter().copied()).collect::<Vec<_>>().join(" ")
}

/// The command a macOS LaunchAgent plist runs: its ProgramArguments, as one
/// line. Pure.
pub fn plist_command(body: &str) -> Option<String> {
    let rest = &body[body.find("<key>ProgramArguments</key>")?..];
    let array = &rest[rest.find("<array>")? + "<array>".len()..];
    let array = &array[..array.find("</array>")?];
    let mut out = Vec::new();
    let mut s = array;
    while let Some(i) = s.find("<string>") {
        let v = &s[i + "<string>".len()..];
        let j = v.find("</string>")?;
        out.push(v[..j].to_string());
        s = &v[j + "</string>".len()..];
    }
    (!out.is_empty()).then(|| out.join(" "))
}

/// The command a Linux autostart entry runs: its Exec line. Pure.
pub fn desktop_entry_command(body: &str) -> Option<String> {
    body.lines().find_map(|l| l.strip_prefix("Exec=")).map(|v| v.trim().to_string())
}

/// The value `reg query KEY /v NAME` printed (a REG_SZ). Pure.
pub fn reg_query_value(out: &str) -> Option<String> {
    out.lines().find_map(|l| l.split_once("REG_SZ")).map(|(_, v)| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// The login item is on and runs something other than this app (another
/// copy, an old install, a moved AppImage): it is written again. Pure.
pub fn needs_rewrite(recorded: Option<&str>, wanted: &str) -> bool {
    recorded.map(str::trim) != Some(wanted)
}

/// A path the login item may record: never a copy macOS translocated (run
/// from a quarantined download), which is gone after the app quits. Pure.
pub fn recordable(program: &str) -> bool {
    !program.contains("/AppTranslocation/")
}

/// What the login item runs, for this running copy of the app: the program
/// and its arguments. None where the path cannot be recorded.
fn login_command() -> Option<(String, &'static [&'static str])> {
    #[cfg(target_os = "macos")]
    let (program, args): (String, &'static [&'static str]) = (common::tray_exe().to_str()?.to_string(), &[]);
    #[cfg(not(target_os = "macos"))]
    let (program, args): (String, &'static [&'static str]) = (
        if common::is_appimage() { std::env::var("APPIMAGE").ok()? } else { common::ui_exe().to_str()?.to_string() },
        &["--tray"],
    );
    recordable(&program).then_some((program, args))
}

/// What the login item on this machine runs now, read back from where
/// auto-launch wrote it.
fn recorded_command() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        let p = std::path::Path::new(&home).join("Library/LaunchAgents").join(format!("{LABEL}.plist"));
        plist_command(&std::fs::read_to_string(p).ok()?)
    }
    #[cfg(target_os = "linux")]
    {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| std::path::Path::new(&h).join(".config")))?;
        desktop_entry_command(&std::fs::read_to_string(config.join("autostart").join(format!("{LABEL}.desktop"))).ok()?)
    }
    #[cfg(windows)]
    {
        let mut c = std::process::Command::new("reg");
        c.args(["query", r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "/v", LABEL]);
        common::no_window(&mut c);
        let out = c.stderr(std::process::Stdio::null()).output().ok()?;
        reg_query_value(&String::from_utf8_lossy(&out.stdout))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    None
}

/// The login item follows the app: on every start, when it is on and runs
/// anything but this copy, it is written again for this copy. Off stays off.
fn follow_the_app(l: &auto_launch::AutoLaunch) {
    let Some((program, args)) = login_command() else {
        return;
    };
    if !l.is_enabled().unwrap_or(false) {
        return;
    }
    let recorded = recorded_command();
    let wanted = wanted_command(&program, args);
    if needs_rewrite(recorded.as_deref(), &wanted) {
        let r = l.enable();
        crate::app::log(&format!(
            "autostart: the login item ran {}; now {wanted} ({})",
            recorded.as_deref().unwrap_or("(unreadable)"),
            if r.is_ok() { "rewritten" } else { "rewrite failed" }
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_login_item_that_runs_another_copy_is_rewritten() {
        let here = "/Applications/tunlion.app/Contents/Helpers/tunlion-tray.app/Contents/MacOS/tunlion-tray";
        let old = "/Users/mac/Applications/tunlion.app/Contents/Helpers/tunlion-tray.app/Contents/MacOS/tunlion-tray";
        let want = wanted_command(here, &[]);
        assert_eq!(want, here);
        assert!(needs_rewrite(Some(old), &want));
        assert!(!needs_rewrite(Some(here), &want));
        // On, but nothing readable recorded: written again.
        assert!(needs_rewrite(None, &want));
        // Linux and Windows record arguments too.
        let want = wanted_command("/opt/new/tunlion.AppImage", &["--tray"]);
        assert_eq!(want, "/opt/new/tunlion.AppImage --tray");
        assert!(needs_rewrite(Some("/home/me/Downloads/tunlion-0.9.5.AppImage --tray"), &want));
        assert!(!needs_rewrite(Some("/opt/new/tunlion.AppImage --tray"), &want));
    }

    #[test]
    fn what_each_platform_recorded_is_read_back() {
        // What auto-launch 0.5 writes on macOS.
        let plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n  <dict>\n  <key>Label</key>\n  <string>com.autumated.tunlion.desktop</string>\n  <key>ProgramArguments</key>\n  <array><string>/Users/mac/Applications/tunlion.app/Contents/Helpers/tunlion-tray.app/Contents/MacOS/tunlion-tray</string></array>\n  <key>RunAtLoad</key>\n  <true/>\n  </dict>\n</plist>";
        assert_eq!(plist_command(plist).as_deref(), Some("/Users/mac/Applications/tunlion.app/Contents/Helpers/tunlion-tray.app/Contents/MacOS/tunlion-tray"));
        let two = plist.replace("tunlion-tray</string></array>", "tunlion-tray</string><string>--x</string></array>");
        assert!(plist_command(&two).unwrap().ends_with("tunlion-tray --x"));
        assert_eq!(plist_command("<plist><dict></dict></plist>"), None);
        // And on Linux.
        let entry = "[Desktop Entry]\nType=Application\nVersion=1.0\nName=tunlion\nComment=tunlionstartup script\nExec=/usr/bin/tunlion-desktop --tray\nStartupNotify=false\nTerminal=false";
        assert_eq!(desktop_entry_command(entry).as_deref(), Some("/usr/bin/tunlion-desktop --tray"));
        assert_eq!(desktop_entry_command("[Desktop Entry]\nName=x"), None);
        // And on Windows, from `reg query`.
        let reg = "\r\nHKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\r\n    tunlion    REG_SZ    C:\\Users\\me\\AppData\\Local\\tunlion\\tunlion-desktop.exe --tray\r\n\r\n";
        assert_eq!(reg_query_value(reg).as_deref(), Some("C:\\Users\\me\\AppData\\Local\\tunlion\\tunlion-desktop.exe --tray"));
        assert_eq!(reg_query_value("ERROR: The system was unable to find the specified registry key or value."), None);
    }

    #[test]
    fn a_translocated_copy_is_never_recorded() {
        assert!(recordable("/Applications/tunlion.app/Contents/Helpers/tunlion-tray.app/Contents/MacOS/tunlion-tray"));
        assert!(!recordable("/private/var/folders/x/T/AppTranslocation/1234/d/tunlion.app/Contents/Helpers/tunlion-tray.app/Contents/MacOS/tunlion-tray"));
        assert!(recordable("/usr/bin/tunlion-desktop"));
    }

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
