//! The window against a real tunlion, for the one-interface proof
//! (desktop/scripts/real-mesh-proof.py). With `TUNLION_REAL_MESH_OUT` set to a
//! file and `TUNLION_DESKTOP_CLI` set to a tunlion on a live mesh, this reads
//! what the window shows: every sidebar row, and each device page's status
//! line and facts, and writes them as one JSON object. Without the variable it
//! does nothing.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use slint::{ComponentHandle, Model};
use tunlion_popover as pop;

#[test]
fn what_the_window_shows_of_a_real_mesh() {
    let Some(out) = std::env::var_os("TUNLION_REAL_MESH_OUT") else { return };
    i_slint_backend_testing::init_no_event_loop();
    let ui = pop::AppWindow::new().unwrap();
    pop::window::live(&ui, "this", "off temp").unwrap();
    let rows: Vec<serde_json::Value> = ui
        .get_side()
        .iter()
        .map(|i| {
            serde_json::json!({
                "kind": i.kind, "text": i.text.as_str(),
                "name": i.device.name.as_str(), "right": i.device.right.as_str(),
                "line": i.device.line.as_str(), "spoken": i.device.spoken.as_str(), "online": i.device.online,
            })
        })
        .collect();
    let mut pages = serde_json::Map::new();
    for r in &rows {
        let name = r["name"].as_str().unwrap_or_default();
        if r["kind"] != 2 || name.is_empty() {
            continue;
        }
        let page = pop::AppWindow::new().unwrap();
        pop::window::live(&page, &format!("device={name}"), "").unwrap();
        pages.insert(
            name.to_string(),
            serde_json::json!({
                "status": page.get_device_status().as_str(),
                "glance": page.get_device_glance().iter().map(|f| [f.label.to_string(), f.value.to_string()]).collect::<Vec<_>>(),
            }),
        );
    }
    std::fs::write(out, serde_json::json!({"side": rows, "pages": pages}).to_string()).unwrap();
}
