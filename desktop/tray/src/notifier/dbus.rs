//! Linux: org.freedesktop.Notifications over the session bus, with zbus
//! (already linked for the tray icon through ksni).
//!
//! - A single ask gets Decline and Accept actions, and `default` for a click
//!   on the body, when the server lists the "actions" capability. Otherwise
//!   the notification is plain.
//! - Each notification's action keys carry a fresh nonce
//!   (`accept:<nonce>`), and a press counts only from the server that showed
//!   that notification, for that notification's id and nonce. Notification
//!   ids are the server's, so they repeat after a server restart; the map
//!   from ids to asks is cleared whenever the server's owner changes.
//! - Notify and CloseNotification calls run on a worker thread, never on the
//!   tray's event loop.
//! - A notification is replaced through `replaces_id`, so a confirmation
//!   takes the place of the ask it answers.

use super::{Backend, press};
use crate::Ev;
use crate::app::log;
use crate::notice::{Act, Notice};
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use zbus::blocking::{Connection, Proxy, fdo::DBusProxy, proxy::Builder};
use zbus::proxy::CacheProperties;
use zbus::zvariant::Value;

const DEST: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";

/// What a notification id stands for, as long as the server that issued it
/// is the one on the bus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub nonce: u64,
    /// The server's unique bus name when it issued the id.
    pub owner: String,
}

type Ids = Arc<Mutex<HashMap<u32, Entry>>>;

enum Job {
    Show(Notice),
    Withdraw(String),
}

pub struct Dbus {
    jobs: Sender<Job>,
}

fn proxy(conn: &Connection) -> zbus::Result<Proxy<'static>> {
    Builder::new(conn).destination(DEST)?.path(PATH)?.interface(DEST)?.cache_properties(CacheProperties::No).build()
}

fn lock(ids: &Ids) -> std::sync::MutexGuard<'_, HashMap<u32, Entry>> {
    ids.lock().unwrap_or_else(|e| e.into_inner())
}

/// A nonce per notification, from std's per-process random hash keys.
fn nonce() -> u64 {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    h.finish()
}

/// What a signal from the bus means for us: a press on one of our
/// notifications, from the server that showed it, with that notification's
/// own action key. Anything else is None. Pure.
pub fn decode(entry: Option<&Entry>, sender: Option<&str>, action: &str) -> Option<Act> {
    let e = entry?;
    if sender != Some(e.owner.as_str()) {
        return None;
    }
    if action == "default" {
        return Some(Act::Open);
    }
    let (verb, n) = action.split_once(':')?;
    if n.parse::<u64>().ok()? != e.nonce {
        return None;
    }
    match verb {
        "accept" => Some(Act::Accept),
        "decline" => Some(Act::Decline),
        _ => None,
    }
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
        let ids: Ids = Arc::default();

        // Presses and closes.
        let (ids2, conn2, tx2) = (ids.clone(), conn.clone(), tx.clone());
        std::thread::Builder::new()
            .name("notices".into())
            .spawn(move || {
                let Ok(p) = proxy(&conn2) else { return };
                let Ok(signals) = p.receive_all_signals() else {
                    log("notifications: cannot listen for presses");
                    return;
                };
                for m in signals {
                    let h = m.header();
                    let sender = h.sender().map(|s| s.to_string());
                    let member = h.member().map(|m| m.to_string()).unwrap_or_default();
                    match member.as_str() {
                        "ActionInvoked" => {
                            let Ok((id, action)) = m.body().deserialize::<(u32, String)>() else { continue };
                            let entry = lock(&ids2).get(&id).cloned();
                            match decode(entry.as_ref(), sender.as_deref(), &action) {
                                Some(act) => press(&tx2, &entry.unwrap().key, act),
                                None => log(&format!("notifications: ignored action on id {id} (not ours, or not this server's)")),
                            }
                        }
                        "NotificationClosed" => {
                            let Ok((id, _)) = m.body().deserialize::<(u32, u32)>() else { continue };
                            let mut g = lock(&ids2);
                            if g.get(&id).is_some_and(|e| Some(e.owner.as_str()) == sender.as_deref()) {
                                let key = g.remove(&id).unwrap().key;
                                drop(g);
                                press(&tx2, &key, Act::Closed);
                            }
                        }
                        _ => {}
                    }
                }
            })
            .ok()?;

        // A new server owner: every id we hold belonged to the old one.
        let (ids3, conn3) = (ids.clone(), conn.clone());
        let _ = std::thread::Builder::new().name("notices-owner".into()).spawn(move || {
            let Ok(d) = DBusProxy::new(&conn3) else { return };
            let Ok(changes) = d.receive_name_owner_changed() else { return };
            for c in changes {
                if c.args().is_ok_and(|a| a.name().as_str() == DEST) {
                    lock(&ids3).clear();
                    log("notifications: the notification server changed; forgot its ids");
                }
            }
        });

        // Notify and CloseNotification, off the event loop.
        let (jobs, rx) = channel::<Job>();
        let (ids4, conn4) = (ids.clone(), conn);
        std::thread::Builder::new()
            .name("notices-out".into())
            .spawn(move || {
                let Ok(p) = proxy(&conn4) else { return };
                let d = DBusProxy::new(&conn4).ok();
                for job in rx {
                    match job {
                        Job::Show(n) => show(&p, d.as_ref(), &ids4, actions, &n),
                        Job::Withdraw(key) => {
                            let id = {
                                let mut g = lock(&ids4);
                                let id = g.iter().find(|(_, e)| e.key == key).map(|(id, _)| *id);
                                if let Some(id) = id {
                                    g.remove(&id);
                                }
                                id
                            };
                            if let Some(id) = id {
                                let _: zbus::Result<()> = p.call("CloseNotification", &(id,));
                            }
                        }
                    }
                }
            })
            .ok()?;
        Some(Dbus { jobs })
    }
}

fn show(p: &Proxy<'static>, d: Option<&DBusProxy<'_>>, ids: &Ids, actions: bool, n: &Notice) {
    let owner = d
        .and_then(|d| d.get_name_owner(DEST.try_into().ok()?).ok())
        .map(|o| o.to_string())
        .unwrap_or_default();
    let replaces = {
        let mut g = lock(ids);
        // Ids from another server owner mean nothing to this one.
        g.retain(|_, e| e.owner == owner);
        g.iter().find(|(_, e)| e.key == n.key).map(|(id, _)| *id).unwrap_or(0)
    };
    let nonce = nonce();
    let (dk, ak) = (format!("decline:{nonce}"), format!("accept:{nonce}"));
    let mut acts: Vec<&str> = Vec::new();
    if actions {
        acts.extend(["default", "Open tunlion"]);
        // Decline first, Accept last (on the right, where GNOME puts the
        // affirmative button), so the first button grants nothing.
        if n.decline {
            acts.extend([dk.as_str(), "Decline"]);
        }
        if let Some(a) = &n.accept {
            acts.extend([ak.as_str(), a.as_str()]);
        }
    }
    let mut hints: HashMap<&str, Value> = HashMap::new();
    // An ask waits for an answer; a confirmation goes away by itself.
    let ask = n.decline || n.key.starts_with("asks-");
    hints.insert("urgency", Value::U8(if ask { 1 } else { 0 }));
    if !ask {
        hints.insert("transient", Value::Bool(true));
    }
    let timeout: i32 = if ask { -1 } else { 6000 };
    let r: zbus::Result<u32> = p.call("Notify", &("tunlion", replaces, "", n.title.as_str(), n.body.as_str(), acts, hints, timeout));
    match r {
        Ok(id) => {
            let mut g = lock(ids);
            g.retain(|_, e| e.key != n.key);
            g.insert(id, Entry { key: n.key.clone(), nonce, owner });
        }
        Err(e) => log(&format!("notifications: could not show one ({e})")),
    }
}

impl Backend for Dbus {
    fn show(&mut self, n: &Notice) {
        let _ = self.jobs.send(Job::Show(n.clone()));
    }

    fn withdraw(&mut self, key: &str) {
        let _ = self.jobs.send(Job::Withdraw(key.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_press_counts_only_from_the_issuing_server_with_its_own_key() {
        let e = Entry { key: "ask-7".into(), nonce: 42, owner: ":1.5".into() };
        assert_eq!(decode(Some(&e), Some(":1.5"), "accept:42"), Some(Act::Accept));
        assert_eq!(decode(Some(&e), Some(":1.5"), "decline:42"), Some(Act::Decline));
        assert_eq!(decode(Some(&e), Some(":1.5"), "default"), Some(Act::Open));
        // Another app's notification with a reused id and a generic key.
        assert_eq!(decode(Some(&e), Some(":1.5"), "accept"), None);
        assert_eq!(decode(Some(&e), Some(":1.5"), "accept:41"), None);
        // A restarted server (another unique name), or anyone else.
        assert_eq!(decode(Some(&e), Some(":1.9"), "accept:42"), None);
        assert_eq!(decode(Some(&e), None, "accept:42"), None);
        // An id we never issued.
        assert_eq!(decode(None, Some(":1.5"), "accept:42"), None);
    }
}
