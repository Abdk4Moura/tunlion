//! Daemon/listener readiness in tests and non-daemon waits must come from the
//! signalled ready edge (`oneshot` listener edge), never `serve_at(..., None)` + `sleep`.
use std::path::Path;

#[test]
fn readiness_guard() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).unwrap();
    let ctl = std::fs::read_to_string(root.join("cli/src/ctl.rs")).expect("read ctl.rs");
    assert!(
        !ctl.contains("serve_at(path.clone(), tx, None)"),
        "cli/src/ctl.rs tests must await serve_at's ready oneshot, not sleep"
    );
}
