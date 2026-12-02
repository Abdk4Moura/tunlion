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

/// A plain desktop notification, for the few lines that need no answer, and
/// for asks where notifier.rs found no notification service. Best effort:
/// notify-send, else gdbus.
pub fn notify(title: &str, body: &str) {
    #[cfg(target_os = "linux")]
    {
        // Never waits on the notification service: spawned, then reaped on a
        // thread. `--` ends the options, so a title or body that starts
        // with "-" (a peer's name) is never read as one.
        let spawn = |prog: &str, args: &[&str]| {
            std::process::Command::new(prog)
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map(|mut c| {
                    std::thread::spawn(move || {
                        let _ = c.wait();
                    });
                })
                .is_ok()
        };
        if !spawn("notify-send", &["--app-name=tunlion", "--", title, body]) {
            // gdbus reads each argument as a GVariant: quoted strings, so
            // none is taken for an option. A timeout of 8 s.
            let q = |t: &str| serde_json::to_string(t).unwrap_or_else(|_| "''".into());
            let (t, b) = (q(title), q(body));
            spawn(
                "gdbus",
                &[
                    "call", "--session", "--dest", "org.freedesktop.Notifications",
                    "--object-path", "/org/freedesktop/Notifications",
                    "--method", "org.freedesktop.Notifications.Notify",
                    "'tunlion'", "0", "''", &t, &b, "[]", "{}", "8000",
                ],
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (title, body);
}
