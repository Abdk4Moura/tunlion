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
use std::sync::atomic::{AtomicBool, Ordering};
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

// ---------------------------------------------------------------------------
// Whether notifications are allowed at all (#903, macOS)
//
// macOS ties notification permission to the app's signature. An ad hoc
// signature changes with every build, so after an update (or a re-sign) the
// permission can be gone without a prompt: the tray then shows nothing and
// only knocks. The menu says so instead, and offers System Settings.

/// Notifications are off: denied, or asked for and never allowed.
static OFF: AtomicBool = AtomicBool::new(false);

/// Are notifications off for this app? Always false where the tray cannot
/// tell (Linux, Windows).
pub fn off() -> bool {
    OFF.load(Ordering::SeqCst)
}

#[allow(dead_code)]
fn set_off(v: bool) {
    OFF.store(v, Ordering::SeqCst);
}

/// Ask the OS again (macOS), so the menu line goes once the person turns
/// notifications on. The answer arrives later, on another thread.
pub fn recheck() {
    #[cfg(target_os = "macos")]
    macos::recheck();
}

// The permission states below are driven by the macOS backend only; the
// tests run them on every OS.

/// The tray's own request: not made yet, in flight, granted, refused.
#[allow(dead_code)]
pub const NOT_ASKED: u8 = 0;
#[allow(dead_code)]
pub const ASKING: u8 = 1;
#[allow(dead_code)]
pub const GRANTED: u8 = 2;
#[allow(dead_code)]
pub const REFUSED: u8 = 3;

/// The permission as the OS reports it (UNAuthorizationStatus: provisional
/// and ephemeral count as allowed).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    NotDetermined,
    Denied,
    Allowed,
}

/// After the OS reported `p`, with the tray's request in state `asked`:
/// whether notifications are now off (None: unchanged) and the request's new
/// state. Pure.
/// - Allowed: on; a refused request counts as granted, so posting resumes.
/// - Denied: off; the request is settled as refused (unless one is in
///   flight, which settles itself).
/// - Not determined: off once this tray has asked (the answer did not
///   stick: the re-signed case), and the next ask asks again. Before any
///   request it is the normal fresh state, and nothing is said yet.
#[allow(dead_code)]
pub fn after_check(p: Permission, asked: u8) -> (Option<bool>, u8) {
    match p {
        Permission::Allowed => (Some(false), if asked == REFUSED { GRANTED } else { asked }),
        Permission::Denied => (Some(true), if asked == ASKING { ASKING } else { REFUSED }),
        Permission::NotDetermined => match asked {
            GRANTED | REFUSED => (Some(true), NOT_ASKED),
            other => (None, other),
        },
    }
}

/// After the tray's own request was answered: off, and the request's state.
/// Pure.
#[allow(dead_code)]
pub fn after_request(granted: bool) -> (bool, u8) {
    if granted { (false, GRANTED) } else { (true, REFUSED) }
}

/// Hand a press to the core.
#[allow(dead_code)]
fn press(tx: &Sender<Ev>, key: &str, act: crate::notice::Act) {
    let _ = tx.send(Ev::Cmd(crate::model::Cmd::Notice { key: key.to_string(), act }));
}

/// The local wall-clock time (`15:30`) at unix time `t`, from the local
/// clock (chrono, which "Today" uses too). On every OS.
pub fn clock(t: u64) -> Option<String> {
    use chrono::TimeZone;
    chrono::Local.timestamp_opt(i64::try_from(t).ok()?, 0).single().map(|d| d.format("%H:%M").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #903: denied, or asked and never allowed, turns the menu line on;
    /// allowing in System Settings turns it off and resumes posting.
    #[test]
    fn permission_states_drive_the_menu_line() {
        // A fresh install: nothing said before the first ask.
        assert_eq!(after_check(Permission::NotDetermined, NOT_ASKED), (None, NOT_ASKED));
        assert_eq!(after_check(Permission::NotDetermined, ASKING), (None, ASKING));
        // The request refused (the re-signed app: no prompt, just "not allowed").
        assert_eq!(after_request(false), (true, REFUSED));
        assert_eq!(after_request(true), (false, GRANTED));
        // Still not determined after asking: off, and ask again next time.
        assert_eq!(after_check(Permission::NotDetermined, REFUSED), (Some(true), NOT_ASKED));
        assert_eq!(after_check(Permission::NotDetermined, GRANTED), (Some(true), NOT_ASKED));
        // Denied: off, whatever the request did.
        assert_eq!(after_check(Permission::Denied, NOT_ASKED), (Some(true), REFUSED));
        assert_eq!(after_check(Permission::Denied, GRANTED), (Some(true), REFUSED));
        assert_eq!(after_check(Permission::Denied, ASKING), (Some(true), ASKING));
        // Turned on in System Settings: on, and posting resumes.
        assert_eq!(after_check(Permission::Allowed, REFUSED), (Some(false), GRANTED));
        assert_eq!(after_check(Permission::Allowed, NOT_ASKED), (Some(false), NOT_ASKED));
    }
}
