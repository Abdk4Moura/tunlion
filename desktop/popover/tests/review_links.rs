//! The window's screen-to-screen links, for tools/review: in every render
//! state, click each control as a person would (pointer press and release at
//! its centre, so a scrim takes what it covers) and see which render state
//! the window is then in. Nothing is listed by hand.
//!
//! Writes JSON to `$REVIEW_LINKS_OUT`; without it the test does nothing.
//! Run it with `TUNLION_DESKTOP_CLI=/bin/false`, an empty `PATH`, a scratch
//! `HOME` and no display, so no control can do anything real.
#![cfg(feature = "renders")]

use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery};
use serde_json::{json, Value};
use slint::platform::{PointerEventButton, WindowEvent};
use slint::ComponentHandle;
use tunlion_popover as pop;

/// The scale the renders are made at (render-all.sh).
const SCALE: f32 = 2.0;

struct Window {
    ui: pop::AppWindow,
    state: std::rc::Rc<std::cell::RefCell<pop::window::State>>,
}

fn open(window: &slint::platform::software_renderer::MinimalSoftwareWindow, name: &str, preview: bool) -> Window {
    let ui = pop::AppWindow::new().expect("window");
    let state = pop::window::fixture(&ui, name, preview).expect(name);
    window.dispatch_event(WindowEvent::ScaleFactorChanged { scale_factor: SCALE });
    ui.show().expect("show");
    window.set_size(slint::PhysicalSize::new((pop::window::WIDTH * SCALE) as u32, (pop::window::HEIGHT * SCALE) as u32));
    window.dispatch_event(WindowEvent::Resized { size: slint::LogicalSize::new(pop::window::WIDTH, pop::window::HEIGHT) });
    slint::platform::update_timers_and_animations();
    Window { ui, state }
}

fn elements(ui: &pop::AppWindow) -> Vec<ElementHandle> {
    ElementQuery::from_root(ui)
        .match_predicate(|e| {
            let at = e.absolute_position();
            let size = e.size();
            e.accessible_label().is_some_and(|l| !l.is_empty())
                && size.width > 0.0
                && size.height > 0.0
                && e.computed_opacity() > 0.0
                && at.x >= 0.0
                && at.y >= 0.0
                && at.x < pop::window::WIDTH
                && at.y < pop::window::HEIGHT
        })
        .find_all()
}

fn is_control(e: &ElementHandle) -> bool {
    matches!(
        e.accessible_role(),
        Some(AccessibleRole::Button | AccessibleRole::Tab | AccessibleRole::ListItem | AccessibleRole::Checkbox | AccessibleRole::Switch | AccessibleRole::Combobox | AccessibleRole::TextInput)
    ) && e.accessible_enabled() != Some(false)
}

/// The box in the render's pixels, cut to the window.
fn pixels(e: &ElementHandle) -> [i64; 4] {
    let at = e.absolute_position();
    let size = e.size();
    let w = size.width.min(pop::window::WIDTH - at.x);
    let h = size.height.min(pop::window::HEIGHT - at.y);
    [at.x, at.y, w, h].map(|v| (v * SCALE).round() as i64)
}

/// Everything a reader of the window can tell apart.
fn signature(w: &Window) -> Vec<String> {
    let mut out: Vec<String> = elements(&w.ui)
        .iter()
        .map(|e| format!("{:?} {:?} {:?} {:?} {:?}", e.accessible_role(), e.accessible_label(), e.accessible_value(), e.accessible_checked(), pixels(e)))
        .collect();
    out.sort();
    out
}

/// Where in the window one is: page, sheet, menu, details.
fn place(w: &Window) -> (String, String, bool, bool) {
    (w.state.borrow().sel().to_string(), w.ui.get_sheet().to_string(), w.ui.get_menu_open(), w.ui.get_details_open())
}

#[test]
fn write_the_links_between_render_states() {
    let Ok(out) = std::env::var("REVIEW_LINKS_OUT") else { return };
    let window = pop::headless::install();
    let mut states = Vec::new();
    for (name, preview) in pop::window::STATES {
        let w = open(&window, name, *preview);
        states.push((*name, *preview, place(&w), signature(&w)));
    }
    let mut result = serde_json::Map::new();
    for (name, preview, at, before) in &states {
        let w = open(&window, name, *preview);
        let found: Vec<(Option<AccessibleRole>, String, [i64; 4])> =
            elements(&w.ui).iter().map(|e| (e.accessible_role(), e.accessible_label().unwrap_or_default().to_string(), pixels(e))).collect();
        let controls: Vec<usize> = elements(&w.ui).iter().enumerate().filter(|(_, e)| is_control(e)).map(|(i, _)| i).collect();
        drop(w);
        let mut links: Vec<Value> = Vec::new();
        for i in controls {
            let (_, label, at_px) = &found[i];
            let w = open(&window, name, *preview);
            let centre = slint::LogicalPosition::new((at_px[0] + at_px[2] / 2) as f32 / SCALE, (at_px[1] + at_px[3] / 2) as f32 / SCALE);
            w.ui.window().dispatch_event(WindowEvent::PointerMoved { position: centre });
            w.ui.window().dispatch_event(WindowEvent::PointerPressed { position: centre, button: PointerEventButton::Left });
            w.ui.window().dispatch_event(WindowEvent::PointerReleased { position: centre, button: PointerEventButton::Left });
            w.ui.window().dispatch_event(WindowEvent::PointerExited);
            slint::platform::update_timers_and_animations();
            let now = place(&w);
            let after = signature(&w);
            let mut link = json!({"box": at_px, "label": label});
            // The same view, else the plainest state at the same place: the
            // one named for the page, then the window as it opens.
            let plain = [format!("A/{}", now.0), "A/pop".to_string()];
            let target = states.iter().find(|s| s.0 != *name && s.3 == after).or_else(|| {
                if now == *at {
                    return None;
                }
                let there = |s: &&(&str, bool, _, _)| s.2 == now;
                plain.iter().find_map(|n| states.iter().filter(there).find(|s| s.0 == n)).or_else(|| states.iter().find(there))
            });
            match target {
                _ if after == *before => {
                    link["kind"] = "none".into();
                    link["note"] = "No visible change in the render.".into();
                }
                Some((to, _, to_at, _)) => {
                    let over = |p: &(String, String, bool, bool)| p.2 || (!p.1.is_empty() && p.0 != "letin");
                    link["to"] = (*to).into();
                    link["kind"] = if over(to_at) {
                        "overlay"
                    } else if over(at) {
                        "close"
                    } else if to_at.0 == at.0 {
                        "inplace"
                    } else {
                        "nav"
                    }
                    .into();
                }
                None => {
                    link["kind"] = "none".into();
                    link["note"] = if now == *at { "Changes this view; that result has no capture." } else { "Opens a view that has no capture." }.into();
                }
            }
            links.push(link);
        }
        let anchors: Vec<Value> = found.iter().map(|(_, label, at)| json!({"label": label, "box": at})).collect();
        result.insert(name.to_string(), json!({"page": at.0, "sheet": at.1, "links": links, "anchors": anchors}));
    }
    std::fs::write(&out, serde_json::to_string_pretty(&Value::Object(result)).unwrap()).expect(&out);
}
