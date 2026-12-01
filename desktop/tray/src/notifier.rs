//! Draws notice.rs's notifications with each OS's own notification service
//! and reports what was pressed, as `Cmd::Notice`, back to the core:
//! - Linux: org.freedesktop.Notifications over D-Bus, with Accept and
//!   Decline when the server offers actions (notifier/dbus.rs);
//! - macOS: UNUserNotificationCenter from the tray helper app; Accept
//!   requires the Mac to be unlocked (notifier/macos.rs);
//! - Windows: a toast; clicking it opens the asks (notifier/windows.rs).
//!
//! A backend is made at the first ask, not at start: an idle tray with no
//! asks loads none of this, and macOS asks for permission only then.

use crate::Ev;
use crate::notice::Notice;
use std::sync::mpsc::Sender;

#[cfg(target_os = "linux")]
mod dbus;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

pub trait Backend {
    /// Show `n`, in place of any notification with the same key.
    fn show(&mut self, n: &Notice);
    /// Take the notification with this key down, if it is up.
    fn withdraw(&mut self, key: &str);
}

/// The backend for this OS, or None where there is no notification service
/// to talk to (then the tray icon's knock and the menu remain).
pub fn backend(tx: Sender<Ev>) -> Option<Box<dyn Backend>> {
    #[cfg(target_os = "linux")]
    return dbus::Dbus::new(tx).map(|b| Box::new(b) as Box<dyn Backend>);
    #[cfg(target_os = "macos")]
    return macos::Mac::new(tx).map(|b| Box::new(b) as Box<dyn Backend>);
    #[cfg(windows)]
    return windows::Toasts::new(tx).map(|b| Box::new(b) as Box<dyn Backend>);
    #[allow(unreachable_code)]
    {
        let _ = tx;
        None
    }
}

/// Hand a press to the core.
#[allow(dead_code)]
fn press(tx: &Sender<Ev>, key: &str, act: crate::notice::Act) {
    let _ = tx.send(Ev::Cmd(crate::model::Cmd::Notice { key: key.to_string(), act }));
}

/// The local wall-clock time (`15:30`) at unix time `t`, from the OS's
/// `date`, so the tray links no time-zone database. None on Windows.
pub fn clock(t: u64) -> Option<String> {
    let args: Vec<String> = if cfg!(target_os = "macos") {
        vec!["-r".into(), t.to_string(), "+%H:%M".into()]
    } else if cfg!(target_os = "linux") {
        vec!["-d".into(), format!("@{t}"), "+%H:%M".into()]
    } else {
        return None;
    };
    let out = std::process::Command::new("date").args(&args).stderr(std::process::Stdio::null()).output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && s.len() == 5 && s.as_bytes()[2] == b':').then_some(s)
}
