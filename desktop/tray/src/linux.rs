//! Linux: a StatusNotifierItem over D-Bus (ksni), with no GTK and no webview.
//!
//! Where no StatusNotifierWatcher is on the session bus (vanilla GNOME
//! without the AppIndicator extension), there is no icon. The app then keeps
//! working through notifications and its window. The launcher opens the
//! window and shows a one-line hint about the extension.

use crate::app::{Core, log};
use crate::icon;
use crate::model::{Cmd, Item, View};
use crate::Ev;
use ksni::blocking::TrayMethods;
use ksni::menu::{CheckmarkItem, StandardItem, SubMenu};
use ksni::MenuItem;
use std::sync::mpsc::{Receiver, Sender};
use std::time::Duration;

struct Sni {
    items: Vec<Item>,
    look: icon::Look,
    tx: Sender<Ev>,
}

/// dbusmenu reads `_` as a mnemonic marker; a literal one is doubled.
fn esc(l: &str) -> String {
    l.replace('_', "__")
}

fn convert(items: &[Item]) -> Vec<MenuItem<Sni>> {
    items
        .iter()
        .map(|i| match i {
            Item::Sep => MenuItem::Separator,
            Item::Label(l) => StandardItem { label: esc(l), enabled: false, ..Default::default() }.into(),
            Item::Action { label, cmd } => {
                let cmd = cmd.clone();
                StandardItem {
                    label: esc(label),
                    activate: Box::new(move |t: &mut Sni| {
                        let _ = t.tx.send(Ev::Cmd(cmd.clone()));
                    }),
                    ..Default::default()
                }
                .into()
            }
            Item::Check { label, checked, cmd } => {
                let cmd = cmd.clone();
                CheckmarkItem {
                    label: esc(label),
                    checked: *checked,
                    activate: Box::new(move |t: &mut Sni| {
                        let _ = t.tx.send(Ev::Cmd(cmd.clone()));
                    }),
                    ..Default::default()
                }
                .into()
            }
            Item::Sub { label, items } => SubMenu { label: esc(label), submenu: convert(items), ..Default::default() }.into(),
        })
        .collect()
}

impl ksni::Tray for Sni {
    fn id(&self) -> String {
        "tunlion".into()
    }
    fn title(&self) -> String {
        "tunlion".into()
    }
    fn category(&self) -> ksni::Category {
        ksni::Category::Communications
    }
    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        [22u32, 32, 44]
            .iter()
            .map(|&s| ksni::Icon { width: s as i32, height: s as i32, data: icon::argb(s, self.look) })
            .collect()
    }
    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip { title: "tunlion".into(), ..Default::default() }
    }
    /// A left click opens the popover body as a small window. Under Wayland
    /// a window cannot place itself, so it opens where the compositor puts it.
    fn activate(&mut self, x: i32, y: i32) {
        let at = (std::env::var_os("WAYLAND_DISPLAY").is_none() && (x, y) != (0, 0)).then_some((x, y));
        let _ = self.tx.send(Ev::Cmd(Cmd::Open(View::Tray { at })));
    }
    fn menu(&self) -> Vec<MenuItem<Self>> {
        convert(&self.items)
    }
}

pub fn run(mut core: Core, rx: Receiver<Ev>, tx: Sender<Ev>) {
    let mut look = icon::Look::plain(false);
    let mut items = core.menu();
    let sni = Sni { items: items.clone(), look, tx };
    let handle = match sni.spawn() {
        Ok(h) => Some(h),
        Err(e) => {
            log(&format!("no tray icon here ({e}); working through the window and notifications"));
            core.no_tray = true;
            None
        }
    };
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(Ev::Snap(s)) => core.apply(s),
            Ok(Ev::Cmd(c)) => {
                if !core.run(c) {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => break,
        }
        if !core.tick() {
            break;
        }
        let new_items = core.menu();
        let new_look = icon::look_for(core.asks(), core.busy(), core.knock_left, core.frame, core.reduced_motion, false);
        if new_items != items || new_look != look {
            items = new_items;
            look = new_look;
            if let Some(h) = &handle {
                let (i2, l2) = (items.clone(), look);
                h.update(move |t: &mut Sni| {
                    t.items = i2;
                    t.look = l2;
                });
            }
        }
    }
    if let Some(h) = handle {
        h.shutdown();
    }
}
