//! The few OS questions the tray asks, each answered without a GUI toolkit.

/// Reduced motion: the tray icon then never animates.
pub fn reduced_motion() -> bool {
    if std::env::var_os("TUNLION_REDUCED_MOTION").is_some() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        // GNOME and most GTK desktops; KDE maps its animation speed here.
        let out = std::process::Command::new("gsettings")
            .args(["get", "org.gnome.desktop.interface", "enable-animations"])
            .stderr(std::process::Stdio::null())
            .output();
        return matches!(out, Ok(o) if String::from_utf8_lossy(&o.stdout).trim() == "false");
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("defaults")
            .args(["read", "com.apple.universalaccess", "reduceMotion"])
            .stderr(std::process::Stdio::null())
            .output();
        return matches!(out, Ok(o) if String::from_utf8_lossy(&o.stdout).trim() == "1");
    }
    #[cfg(windows)]
    {
        // "Show animations in Windows" off.
        let mut c = std::process::Command::new("reg");
        c.args(["query", r"HKCU\Control Panel\Desktop\WindowMetrics", "/v", "MinAnimate"]);
        tunlion_desktop_common::no_window(&mut c);
        let out = c.stderr(std::process::Stdio::null()).output();
        return matches!(out, Ok(o) if String::from_utf8_lossy(&o.stdout).contains("REG_SZ    0"));
    }
    #[allow(unreachable_code)]
    false
}

/// A desktop notification, used where there is no tray icon (GNOME without
/// the AppIndicator extension). Best effort: notify-send, else gdbus.
pub fn notify(title: &str, body: &str) {
    #[cfg(target_os = "linux")]
    {
        let ok = std::process::Command::new("notify-send")
            .args(["--app-name=tunlion", title, body])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            let _ = std::process::Command::new("gdbus")
                .args([
                    "call", "--session", "--dest", "org.freedesktop.Notifications",
                    "--object-path", "/org/freedesktop/Notifications",
                    "--method", "org.freedesktop.Notifications.Notify",
                    "tunlion", "0", "", title, body, "[]", "{}", "-1",
                ])
                .stdout(std::process::Stdio::null())
                .status();
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (title, body);
}
