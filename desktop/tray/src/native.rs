//! Windows and macOS: a native tray icon and menu (tray-icon and muda on a
//! tao event loop), with no webview linked.
//! - Windows: a left click opens the popover next to the icon, a right click
//!   opens the menu.
//! - macOS: any click opens the menu, as a menu-bar item does. "Open
//!   tunlion" in it opens the window.
//!
//! The status item is created exactly once, at start. Later changes (the
//! menu after a poll, the icon's frames) only update that item. tray.log
//! records the creation, or why it failed, and where the item landed.

use crate::app::Core;
use crate::icon;
use crate::model::{Cmd, Item, View};
use crate::Ev;
use std::collections::HashMap;
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant};
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::menu::{CheckMenuItem, IsMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

enum User {
    Tray(TrayIconEvent),
    Menu(MenuEvent),
    Ev(Ev),
}

const TEMPLATE: bool = cfg!(target_os = "macos");
const SIZE: u32 = if cfg!(target_os = "macos") { 36 } else { 32 };
/// A left click opens the menu on macOS and the popover on Windows.
const MENU_ON_LEFT_CLICK: bool = cfg!(target_os = "macos");

/// Create the one status item. Called once; a failure is logged, never
/// retried in a loop (re-creating a status item churns the menu bar).
fn create_tray(items: &[Item], ids: &mut HashMap<String, Cmd>, look: icon::Look) -> Option<TrayIcon> {
    let menu = build_menu(items, ids);
    let Some(ic) = tray_icon(look) else {
        crate::app::log("tray icon: the icon image could not be made; no status item");
        return None;
    };
    match TrayIconBuilder::new()
        .with_tooltip("tunlion")
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(MENU_ON_LEFT_CLICK)
        .with_icon(ic)
        .with_icon_as_template(TEMPLATE)
        .build()
    {
        Ok(t) => {
            crate::app::log(&format!("tray icon: status item created (pid {})", std::process::id()));
            Some(t)
        }
        Err(e) => {
            crate::app::log(&format!("tray icon: status item NOT created: {e}"));
            None
        }
    }
}

fn tray_icon(look: icon::Look) -> Option<tray_icon::Icon> {
    tray_icon::Icon::from_rgba(icon::rgba(SIZE, look), SIZE, SIZE).ok()
}

fn build_menu(items: &[Item], ids: &mut HashMap<String, Cmd>) -> Menu {
    let m = Menu::new();
    for it in items {
        append(&m, it, ids);
    }
    m
}

fn kids(items: &[Item], ids: &mut HashMap<String, Cmd>) -> Vec<Box<dyn IsMenuItem>> {
    let mut v: Vec<Box<dyn IsMenuItem>> = Vec::new();
    for i in items {
        match i {
            Item::Sep => v.push(Box::new(PredefinedMenuItem::separator())),
            Item::Label(l) => v.push(Box::new(MenuItem::new(l, false, None))),
            Item::Action { label, cmd } => {
                let mi = MenuItem::new(label, true, None);
                ids.insert(mi.id().0.clone(), cmd.clone());
                v.push(Box::new(mi));
            }
            Item::Check { label, checked, cmd } => {
                let mi = CheckMenuItem::new(label, true, *checked, None);
                ids.insert(mi.id().0.clone(), cmd.clone());
                v.push(Box::new(mi));
            }
            Item::Sub { label, items } => {
                let k = kids(items, ids);
                let refs: Vec<&dyn IsMenuItem> = k.iter().map(|b| b.as_ref()).collect();
                if let Ok(s) = Submenu::with_items(label, true, &refs) {
                    v.push(Box::new(s));
                }
            }
        }
    }
    v
}

fn append(m: &Menu, it: &Item, ids: &mut HashMap<String, Cmd>) {
    for k in kids(std::slice::from_ref(it), ids) {
        let _ = m.append(k.as_ref());
    }
}

pub fn run(core: Core, rx: Receiver<Ev>, _tx: Sender<Ev>) {
    #[allow(unused_mut)]
    let mut event_loop = EventLoopBuilder::<User>::with_user_event().build();
    #[cfg(target_os = "macos")]
    {
        // An accessory app: no Dock icon, no app menu.
        use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
        let dock = tunlion_desktop_common::shows_in_dock(tunlion_desktop_common::Role::Tray);
        event_loop.set_activation_policy(if dock { ActivationPolicy::Regular } else { ActivationPolicy::Accessory });
    }
    run_loop(event_loop, core, rx)
}

fn run_loop(event_loop: tao::event_loop::EventLoop<User>, mut core: Core, rx: Receiver<Ev>) {
    let p1 = event_loop.create_proxy();
    TrayIconEvent::set_event_handler(Some(move |e| {
        let _ = p1.send_event(User::Tray(e));
    }));
    let p2 = event_loop.create_proxy();
    MenuEvent::set_event_handler(Some(move |e| {
        let _ = p2.send_event(User::Menu(e));
    }));
    let p3 = event_loop.create_proxy();
    std::thread::spawn(move || {
        while let Ok(ev) = rx.recv() {
            if p3.send_event(User::Ev(ev)).is_err() {
                break;
            }
        }
    });
    let mut tray: Option<TrayIcon> = None;
    let mut created = false;
    let mut placed_logged = false;
    let started = Instant::now();
    let mut ids: HashMap<String, Cmd> = HashMap::new();
    let mut items: Vec<Item> = Vec::new();
    let mut look = icon::Look::plain(TEMPLATE);
    let mut next_tick = Instant::now();
    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::WaitUntil(next_tick);
        let mut cmd: Option<Cmd> = None;
        match event {
            Event::NewEvents(StartCause::Init) if !created => {
                created = true;
                items = core.menu();
                tray = create_tray(&items, &mut ids, look);
            }
            Event::UserEvent(User::Tray(TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, rect, .. }))
                if !MENU_ON_LEFT_CLICK =>
            {
                // Anchor the popover under the icon (macOS, top bar) or above it
                // (Windows, taskbar at the bottom); the window process clamps it
                // to the screen.
                let x = rect.position.x as i32 + rect.size.width as i32 / 2;
                let y = if cfg!(target_os = "macos") { rect.position.y as i32 + rect.size.height as i32 } else { rect.position.y as i32 };
                cmd = Some(Cmd::Open(View::Tray { at: Some((x, y)) }));
            }
            Event::UserEvent(User::Menu(e)) => cmd = ids.get(&e.id.0).cloned(),
            Event::UserEvent(User::Ev(Ev::Snap(s))) => core.apply(s),
            Event::UserEvent(User::Ev(Ev::Cmd(c))) => cmd = Some(c),
            Event::NewEvents(StartCause::ResumeTimeReached { .. }) => {
                next_tick = Instant::now() + Duration::from_millis(250);
                *flow = ControlFlow::WaitUntil(next_tick);
                if !core.tick() {
                    tray.take();
                    *flow = ControlFlow::Exit;
                    return;
                }
            }
            _ => {}
        }
        if let Some(c) = cmd {
            if !core.run(c) {
                tray.take();
                *flow = ControlFlow::Exit;
                return;
            }
        }
        if let Some(t) = &tray {
            // Where the item landed, once, a few seconds in. An item the
            // menu bar never placed shows up here (no rect, or off screen).
            if !placed_logged && started.elapsed() > Duration::from_secs(3) {
                placed_logged = true;
                match t.rect() {
                    Some(r) => {
                        crate::app::log(&format!(
                            "tray icon: status item at {:.0},{:.0} size {}x{}",
                            r.position.x, r.position.y, r.size.width, r.size.height
                        ));
                        // Where a popover opened from a notification goes:
                        // the same point a click on the icon would give.
                        let x = r.position.x as i32 + r.size.width as i32 / 2;
                        let y = if cfg!(target_os = "macos") { r.position.y as i32 + r.size.height as i32 } else { r.position.y as i32 };
                        core.anchor = Some((x, y));
                    }
                    None => crate::app::log("tray icon: status item has no position (not placed)"),
                }
            }
            let new_items = core.menu();
            if new_items != items {
                items = new_items;
                ids.clear();
                let _ = t.set_menu(Some(Box::new(build_menu(&items, &mut ids))));
            }
            let new_look = icon::look_for(core.asks(), core.busy(), core.knock_left, core.frame, core.reduced_motion, TEMPLATE);
            if new_look != look {
                look = new_look;
                let _ = t.set_icon(tray_icon(look));
                #[cfg(target_os = "macos")]
                t.set_icon_as_template(TEMPLATE);
            }
        }
    });
}
