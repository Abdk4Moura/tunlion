//! Windows: a toast, through WinRT (the `windows` crate tao already links).
//! The AppUserModelID is the one the NSIS installer puts on the Start menu
//! shortcut (tauri's bundle identifier), which is what lets an unpackaged
//! app show a toast at all.
//!
//! Clicking the toast opens the dashboard on the asks. It has no Accept or
//! Decline buttons yet: a button that works after the toast moves to the
//! Action Center needs a registered COM activator, and keeping a toast's
//! buttons off the lock screen is not verified yet. Until both are done, the
//! answer is given in the dashboard or the tray menu.

use super::{Backend, press};
use crate::Ev;
use crate::app::log;
use crate::notice::{Act, Notice};
use std::collections::HashMap;
use std::sync::mpsc::Sender;
use windows::Data::Xml::Dom::XmlDocument;
use windows::Foundation::TypedEventHandler;
use windows::UI::Notifications::{ToastNotification, ToastNotificationManager, ToastNotifier};
use windows::core::{HSTRING, IInspectable};

/// The AUMID on the Start menu shortcut (tauri.conf.json `identifier`).
const AUMID: &str = "com.autumated.tunlion.desktop";
const GROUP: &str = "asks";

pub struct Toasts {
    tx: Sender<Ev>,
    notifier: ToastNotifier,
    /// The toasts on screen, kept so their Activated handlers stay alive.
    shown: HashMap<String, ToastNotification>,
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// The toast's tag: at most 64 characters.
fn tag(key: &str) -> HSTRING {
    HSTRING::from(&key[..key.len().min(64)])
}

impl Toasts {
    pub fn new(tx: Sender<Ev>) -> Option<Toasts> {
        match ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(AUMID)) {
            Ok(notifier) => Some(Toasts { tx, notifier, shown: HashMap::new() }),
            Err(e) => {
                log(&format!("notifications: no toast notifier ({e})"));
                None
            }
        }
    }

    fn toast(&self, n: &Notice) -> windows::core::Result<ToastNotification> {
        let mut xml = String::from("<toast launch=\"open\"><visual><binding template=\"ToastGeneric\">");
        xml.push_str(&format!("<text>{}</text>", esc(&n.title)));
        if !n.body.is_empty() {
            xml.push_str(&format!("<text>{}</text>", esc(&n.body)));
        }
        xml.push_str("</binding></visual>");
        if n.accept.is_none() && !n.key.starts_with("asks-") {
            xml.push_str("<audio silent=\"true\"/>");
        }
        xml.push_str("</toast>");
        let doc = XmlDocument::new()?;
        doc.LoadXml(&HSTRING::from(xml))?;
        let t = ToastNotification::CreateToastNotification(&doc)?;
        t.SetTag(&tag(&n.key))?;
        t.SetGroup(&HSTRING::from(GROUP))?;
        let (tx, key) = (self.tx.clone(), n.key.clone());
        t.Activated(&TypedEventHandler::<ToastNotification, IInspectable>::new(move |_, _| {
            press(&tx, &key, Act::Open);
            Ok(())
        }))?;
        Ok(t)
    }
}

impl Backend for Toasts {
    fn show(&mut self, n: &Notice) {
        self.withdraw(&n.key);
        match self.toast(n).and_then(|t| self.notifier.Show(&t).map(|_| t)) {
            Ok(t) => {
                self.shown.insert(n.key.clone(), t);
            }
            Err(e) => log(&format!("notifications: toast not shown ({e})")),
        }
    }

    fn withdraw(&mut self, key: &str) {
        if let Some(t) = self.shown.remove(key) {
            let _ = self.notifier.Hide(&t);
        }
        if let Ok(h) = ToastNotificationManager::History() {
            let _ = h.RemoveGroupedTagWithId(&tag(key), &HSTRING::from(GROUP), &HSTRING::from(AUMID));
        }
    }
}
