//! Linux: org.freedesktop.Notifications over the session bus, with zbus
//! (already linked for the tray icon through ksni).
//!
//! - A single ask gets the actions `accept` and `decline`, and `default`
//!   for a click on the body, when the server lists the "actions"
//!   capability. Otherwise the notification is plain.
//! - One thread reads ActionInvoked and NotificationClosed. zbus delivers
//!   only signals sent by the current owner of org.freedesktop.Notifications,
//!   so another program on the bus cannot fake a press.
//! - A notification is replaced through `replaces_id`, so a confirmation
//!   takes the place of the ask it answers.

use super::{Backend, press};
use crate::Ev;
use crate::app::log;
use crate::notice::{Act, Notice};
use std::collections::HashMap;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use zbus::blocking::{Connection, Proxy, proxy::Builder};
use zbus::proxy::CacheProperties;
use zbus::zvariant::Value;

const DEST: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";

pub struct Dbus {
    proxy: Proxy<'static>,
    actions: bool,
    /// Our key for each server id, shared with the signal thread.
    ids: Arc<Mutex<HashMap<u32, String>>>,
}

fn proxy(conn: &Connection) -> zbus::Result<Proxy<'static>> {
    Builder::new(conn).destination(DEST)?.path(PATH)?.interface(DEST)?.cache_properties(CacheProperties::No).build()
}

impl Dbus {
    pub fn new(tx: Sender<Ev>) -> Option<Dbus> {
        let conn = match Connection::session() {
            Ok(c) => c,
            Err(e) => {
                log(&format!("notifications: no session bus ({e})"));
                return None;
            }
        };
        let p = proxy(&conn).ok()?;
        let caps: Vec<String> = match p.call("GetCapabilities", &()) {
            Ok(c) => c,
            Err(e) => {
                log(&format!("notifications: no notification server ({e})"));
                return None;
            }
        };
        let actions = caps.iter().any(|c| c == "actions");
        log(&format!("notifications: D-Bus server, actions {}", if actions { "yes" } else { "no" }));
        let ids: Arc<Mutex<HashMap<u32, String>>> = Arc::default();
        let (ids2, conn2) = (ids.clone(), conn.clone());
        let spawned = std::thread::Builder::new().name("notices".into()).spawn(move || {
            let Ok(p) = proxy(&conn2) else { return };
            let Ok(signals) = p.receive_all_signals() else {
                log("notifications: cannot listen for presses");
                return;
            };
            for m in signals {
                let h = m.header();
                let Some(member) = h.member().map(|m| m.to_string()) else { continue };
                let (id, act) = match member.as_str() {
                    "ActionInvoked" => match m.body().deserialize::<(u32, String)>() {
                        Ok((id, a)) => (
                            id,
                            match a.as_str() {
                                "accept" => Act::Accept,
                                "decline" => Act::Decline,
                                "default" => Act::Open,
                                _ => continue,
                            },
                        ),
                        Err(_) => continue,
                    },
                    "NotificationClosed" => match m.body().deserialize::<(u32, u32)>() {
                        Ok((id, _)) => (id, Act::Closed),
                        Err(_) => continue,
                    },
                    _ => continue,
                };
                let key = {
                    let mut g = ids2.lock().unwrap_or_else(|e| e.into_inner());
                    if act == Act::Closed { g.remove(&id) } else { g.get(&id).cloned() }
                };
                if let Some(key) = key {
                    press(&tx, &key, act);
                }
            }
        });
        if spawned.is_err() {
            return None;
        }
        Some(Dbus { proxy: p, actions, ids })
    }

    fn id_of(&self, key: &str) -> Option<u32> {
        let g = self.ids.lock().unwrap_or_else(|e| e.into_inner());
        g.iter().find(|(_, k)| k.as_str() == key).map(|(id, _)| *id)
    }
}

impl Backend for Dbus {
    fn show(&mut self, n: &Notice) {
        let replaces = self.id_of(&n.key).unwrap_or(0);
        let mut actions: Vec<&str> = Vec::new();
        if self.actions {
            actions.extend(["default", "Open tunlion"]);
            if let Some(a) = &n.accept {
                // Decline first, Accept last (on the right, where GNOME puts the
                // affirmative button), so the first button grants nothing.
                actions.extend(["decline", "Decline", "accept", a.as_str()]);
            }
        }
        let mut hints: HashMap<&str, Value> = HashMap::new();
        // An ask waits for an answer; a confirmation goes away by itself.
        let ask = n.accept.is_some() || n.key.starts_with("asks-");
        hints.insert("urgency", Value::U8(if ask { 1 } else { 0 }));
        if !ask {
            hints.insert("transient", Value::Bool(true));
        }
        let timeout: i32 = if ask { -1 } else { 6000 };
        let r: zbus::Result<u32> =
            self.proxy.call("Notify", &("tunlion", replaces, "", n.title.as_str(), n.body.as_str(), actions, hints, timeout));
        match r {
            Ok(id) => {
                let mut g = self.ids.lock().unwrap_or_else(|e| e.into_inner());
                g.retain(|_, k| *k != n.key);
                g.insert(id, n.key.clone());
            }
            Err(e) => log(&format!("notifications: could not show one ({e})")),
        }
    }

    fn withdraw(&mut self, key: &str) {
        if let Some(id) = self.id_of(key) {
            self.ids.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
            let _: zbus::Result<()> = self.proxy.call("CloseNotification", &(id,));
        }
    }
}
