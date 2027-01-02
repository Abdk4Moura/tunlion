//! The focus ring is for the keyboard, as CSS :focus-visible: a pointer
//! click on a control focuses it with no ring, and Tab to the same control
//! rings it. Checked on the pixels the software renderer draws, in dark
//! (where the ring is the near-white ink: the owner's "white outline"), for the controls pressed most:
//! the sidebar NavItem and DeviceRow, a Button, and the popover's device
//! Row and Button.
//!
//! One test in its own process: the headless platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, SharedString};
use std::path::{Path, PathBuf};
use tunlion_popover as pop;

struct Shot {
    w: usize,
    rgba: Vec<u8>,
}

impl Shot {
    fn read(p: &Path) -> Shot {
        let dec = png::Decoder::new(std::io::BufReader::new(std::fs::File::open(p).unwrap()));
        let mut r = dec.read_info().unwrap();
        let mut buf = vec![0; r.output_buffer_size().unwrap()];
        let info = r.next_frame(&mut buf).unwrap();
        Shot { w: info.width as usize, rgba: buf }
    }
    /// Bright: the ring's ink in dark (near white, a little dimmed on a
    /// page under a scrim or fade), far from every dark surface and fill.
    fn bright(&self, x: usize, y: usize) -> bool {
        let i = (y * self.w + x) * 4;
        self.rgba[i..i + 3].iter().all(|&c| c >= 160)
    }
    /// Row `y` is a line across the middle of x0..x1.
    fn line(&self, x0: usize, x1: usize, y: usize) -> bool {
        (x0..x1).filter(|&x| self.bright(x, y)).count() * 10 >= (x1 - x0) * 9
    }
}

/// A ring is drawn round `e`: a line in the 3 px just above it and in the
/// 3 px just below it (a ring sits 1 to 3 px outside its control). Both
/// sides, so the ring of the control above or below does not count.
fn ringed(shot: &Shot, e: &ElementHandle) -> bool {
    let (p, s) = (e.absolute_position(), e.size());
    let (x0, x1) = ((p.x + s.width * 0.3) as usize, (p.x + s.width * 0.7) as usize);
    let (top, bottom) = (p.y.round() as usize, (p.y + s.height).round() as usize);
    (top - 3..top).any(|y| shot.line(x0, x1, y)) && (bottom..bottom + 3).any(|y| shot.line(x0, x1, y))
}

fn key(w: &slint::Window, k: impl Into<SharedString>) {
    let t: SharedString = k.into();
    w.dispatch_event(WindowEvent::KeyPressed { text: t.clone() });
    w.dispatch_event(WindowEvent::KeyReleased { text: t });
}

/// Tab away and Shift+Tab back: the keyboard puts focus on the control.
fn tab_back(w: &slint::Window) {
    key(w, Key::Tab);
    w.dispatch_event(WindowEvent::KeyPressed { text: Key::Shift.into() });
    key(w, Key::Tab);
    w.dispatch_event(WindowEvent::KeyReleased { text: Key::Shift.into() });
}

/// A pointer click at the control's centre, as the mouse sends it.
fn click(w: &slint::Window, e: &ElementHandle) {
    let (p, s) = (e.absolute_position(), e.size());
    let position = LogicalPosition::new(p.x + s.width / 2.0, p.y + s.height / 2.0);
    w.dispatch_event(WindowEvent::PointerMoved { position });
    w.dispatch_event(WindowEvent::PointerPressed { position, button: PointerEventButton::Left });
    w.dispatch_event(WindowEvent::PointerReleased { position, button: PointerEventButton::Left });
    w.dispatch_event(WindowEvent::PointerExited);
}

fn find(root: &impl i_slint_backend_testing::ElementRoot, label: &str, role: AccessibleRole) -> ElementHandle {
    ElementQuery::from_root(root)
        .match_accessible_role(role)
        .find_all()
        .into_iter()
        .find(|e| e.accessible_label().is_some_and(|l| l.contains(label)))
        .unwrap_or_else(|| panic!("no {role:?} {label:?}"))
}

fn scratch() -> PathBuf {
    let d = std::env::temp_dir().join(format!("tl-focus-ring-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn a_click_leaves_no_ring_and_tab_rings_the_same_control() {
    let hw = pop::headless::install();
    let d = scratch();
    // Nothing a press runs reaches a real tunlion.
    // SAFETY: set before any thread of this test reads the environment.
    unsafe { std::env::set_var("TUNLION_DESKTOP_CLI", "/bin/false") };
    let mut n = 0;

    let ui = pop::AppWindow::new().unwrap();
    ui.global::<pop::Theme>().set_force(2);
    pop::window::fixture(&ui, "R/groups", true).unwrap();
    let mut shot = |ui: &pop::AppWindow| {
        n += 1;
        let p = d.join(format!("w{n}.png"));
        pop::headless::render_window_png(&hw, ui, pop::window::WIDTH, pop::window::HEIGHT, 1.0, &p).unwrap();
        Shot::read(&p)
    };
    shot(&ui);
    let w = ui.window();
    for (label, role) in [
        ("Groups", AccessibleRole::Tab),
        ("1 offline", AccessibleRole::Button),
        ("dvps, online", AccessibleRole::Tab),
    ] {
        click(w, &find(&ui, label, role));
        assert!(!ringed(&shot(&ui), &find(&ui, label, role)), "a click on {label:?} left a focus ring");
        tab_back(w);
        assert!(ringed(&shot(&ui), &find(&ui, label, role)), "Tab to {label:?} drew no focus ring");
    }
    ui.hide().unwrap();
    drop(ui);

    let ui = pop::Popover::new().unwrap();
    ui.global::<pop::Theme>().set_force(2);
    pop::popover_state(&ui, "B/devices", false).unwrap();
    let mut shot = |ui: &pop::Popover| {
        n += 1;
        let p = d.join(format!("p{n}.png"));
        pop::headless::render_png(&hw, ui, 1.0, &p).unwrap();
        Shot::read(&p)
    };
    shot(&ui);
    let w = ui.window();
    for (label, role) in [("2 offline", AccessibleRole::Button), ("media-pc, online", AccessibleRole::ListItem)] {
        click(w, &find(&ui, label, role));
        assert!(!ringed(&shot(&ui), &find(&ui, label, role)), "a click on the popover's {label:?} left a focus ring");
        tab_back(w);
        assert!(ringed(&shot(&ui), &find(&ui, label, role)), "Tab to the popover's {label:?} drew no focus ring");
    }
    for f in std::fs::read_dir(&d).unwrap().flatten() {
        let _ = std::fs::remove_file(f.path());
    }
    let _ = std::fs::remove_dir(&d);
}
