//! A deep link reaches the one native window in one place:
//! `tunlion_desktop_common::hand_route`, called by the tray for its live
//! window and by a second window start (`claim_window`, the first step of
//! `tunlion-popover --window`). A second writer of the route request, or a
//! window start that skips the claim, would again open a second window or
//! drop the link.

/// Only desktop/common writes the route request.
#[test]
fn only_hand_route_writes_the_window_route_request() {
    let mut stray = Vec::new();
    for (rel, path) in tunlion_source_scan::workspace_files(&["desktop"]) {
        if !rel.ends_with(".rs") || rel == "desktop/common/src/lib.rs" {
            continue;
        }
        let src = tunlion_source_scan::read(path);
        let prod = tunlion_source_scan::production(&src);
        if prod.lines().any(|l| !l.trim_start().starts_with("//") && l.contains("WINDOW_ROUTE_REQUEST") && l.contains("write")) {
            stray.push(rel);
        }
    }
    assert!(stray.is_empty(), "these hand a deep link to the window themselves; use common::hand_route: {stray:?}");
}

/// The window process claims the one window before it draws anything.
#[test]
fn the_window_start_claims_the_one_window() {
    let main = tunlion_source_scan::workspace_read("desktop/popover/src/main.rs");
    let window_branch = main.split("    if args.window {\n").nth(1).expect("the window branch of tunlion-popover");
    let claim = window_branch.find("claim_window(").expect("the window start claims the one window");
    let backend = window_branch.find("init_backend(").expect("the window backend");
    assert!(claim < backend, "the claim comes before the window is drawn");
}
